package versola.oauth.handoff

import com.nimbusds.jose.jwk.Curve
import versola.oauth.client.CentralSyncTokenService
import versola.util.{Base64, CacheSource, CoreConfig, SecurityService}
import zio.http.{Request, Response, Status}
import zio.json.JsonCodec
import zio.json.ast.Json
import zio.{Clock, Duration, Ref, Task, UIO, URLayer, ZIO, ZLayer, durationInt}

import java.security.KeyFactory
import java.security.interfaces.ECPrivateKey
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Instant

/** The cells central knows, as it answers `/configuration/cells/sync` to an auth, and the signing key of this auth's own cell
  * if it is one. */
trait CellSyncClient extends CacheSource[CellSyncClient.Cells]

/** One cell as central describes it to an auth (versolauth/versola#1050).
  *
  * @param publicKeys the public RSA JWKs the cell is known by: one, or two while its key is being replaced. The first is
  *   the one to encrypt to.
  * @param handoffKeys the public EC P-256 JWKs a handoff or registration seal from the cell is verified with: one, or two while a
  *   key is being replaced
  */
case class CellInfo(
    id: String,
    state: String,
    weight: Int,
    regionId: String,
    publicKeys: List[Json.Obj],
    handoffKeys: List[Json.Obj],
) derives JsonCodec

object CellSyncClient:
  /** What this cell signs its seals with: the private key central made for it, and the `kid` its public half is listed under.
    *
    * @param notAfter when central removes the key, given when another key follows it: this cell does not sign with it from then on, whatever
    *   it last read */
  final case class OwnHandoffKey(keyId: String, privateKey: ECPrivateKey, notAfter: Option[Instant]):
    // Never printed, whatever is done with the value that holds it.
    override def toString: String = s"OwnHandoffKey($keyId)"

  /** @param handoffKey `None` for an auth that is no cell, a cell central has no key for, and a key that could not be read
    * @param signableFor how long this cell may go without a successful read and still sign ([[CellRegistry]] holds it to that); none when central
    *   did not say, which is no permission to sign
    * @param confirmed central itself said this just now (an answer, or `304` to the version this holds), as opposed to a copy of an answer
    *   that was stored by an earlier run: what is read from the stored snapshot is not confirmed, and signs nothing */
  final case class Cells(cells: Vector[CellInfo], handoffKey: Option[OwnHandoffKey], signableFor: Option[Duration], confirmed: Boolean)

  /** An unconditional read of the cells is made again after this long, whatever central answered to the version: the stored snapshot of the
    * answer is only written when central answers in full, and its age says how long ago central last confirmed it. */
  val FullReadEvery: Duration = 10.minutes

  val live: URLayer[CoreConfig & CentralSyncTokenService & SecurityService, CellSyncClient] =
    ZLayer.fromZIO:
      for
        config <- ZIO.service[CoreConfig]
        tokens <- ZIO.service[CentralSyncTokenService]
        security <- ZIO.service[SecurityService]
        client <- make(config, tokens, security)
      yield client

  /** A client with nothing read yet: the first read is always in full. */
  def make(config: CoreConfig, tokens: CentralSyncTokenService, security: SecurityService): UIO[CellSyncClient] =
    for
      held <- Ref.make(Option.empty[Held])
      unreadable <- Ref.make(Option.empty[String])
    yield Impl(config, tokens, security, held, unreadable)

  /** @param privateKey base64url of the PKCS#8 bytes of the key, encrypted to the key the caller proved itself with */
  private case class HandoffKeyResponse(keyId: String, privateKey: String, notAfter: Option[Instant]) derives JsonCodec

  private case class CellsResponse(
      cells: Vector[CellInfo],
      handoffKey: Option[HandoffKeyResponse],
      signableFor: Option[Duration],
      version: Option[String],
  ) derives JsonCodec

  /** The last answer central gave in full, the version it carried, and when. */
  case class Held(version: String, cells: Cells, readAt: Instant)

  class Impl(
      config: CoreConfig,
      centralSyncTokenService: CentralSyncTokenService,
      securityService: SecurityService,
      held: Ref[Option[Held]],
      unreadable: Ref[Option[String]],
  ) extends CellSyncClient:
    private val CellsURL = config.central.url / "configuration" / "cells" / "sync"

    /** Asks central for the cells, with the version of the last full answer (`If-None-Match`) when there is one younger than [[FullReadEvery]]:
      * `304` is then the whole answer, and the last one stands, confirmed anew. A copy read from the stored snapshot at start carries no version
      * (nothing was held yet), so the first live read is always in full. A version is held only for an answer that central itself gave and
      * whose own key could be read: otherwise the next read is in full again, never a `304` for a state that lacks the key. */
    override def getAll: Task[Cells] =
      for
        previous <- held.get
        now <- Clock.instant
        conditional = previous.filter(last => Duration.fromInterval(last.readAt, now).compareTo(FullReadEvery) < 0)
        request = conditional.fold(Request.get(CellsURL))(last => Request.get(CellsURL).addHeader("If-None-Match", s"\"${last.version}\""))
        result <- ZIO.scoped:
          centralSyncTokenService.syncRequest(request).flatMap: response =>
            conditional match
              case Some(last) if response.status == Status.NotModified => ZIO.succeed(last.cells.copy(confirmed = true))
              case _ => full(response, now)
      yield result

    private def full(response: Response, now: Instant): ZIO[Any, Throwable, Cells] =
      for
        body <- response.body.asJsonFromCodec[CellsResponse]
        // Live answers carry an `ETag`; what a stored snapshot replays does not.
        confirmed = response.headers.get("ETag").isDefined
        // A key that cannot be read is no key: the cells and the keys of the others are still good, and this cell cannot hand a
        // sign-in over until central serves one it can read. The kid is named, the key and the cause's message are not.
        own <- body.handoffKey match
          case None => ZIO.succeed(Right(None))
          case Some(published) => decrypt(published).map(key => Right(Some(key))).catchAll(failed => ZIO.succeed(Left(failed)))
        cells = Cells(
          cells = body.cells,
          handoffKey = own.toOption.flatten,
          signableFor = body.signableFor,
          confirmed = confirmed,
        )
        _ <- own.fold(failed => noteUnreadable(failed.keyId), _ => unreadable.set(None))
        _ <- held.set(body.version.filter(_ => confirmed && own.isRight).map(version => Held(version = version, cells = cells, readAt = now)))
      yield cells

    /** Said once for a key: the same key unreadable at every poll is the same fact. */
    private def noteUnreadable(keyId: String): UIO[Unit] =
      unreadable.modify(last => (!last.contains(keyId), Some(keyId))).flatMap: first =>
        ZIO.logWarning(s"Could not read the handoff key central published for this cell (kid '$keyId'): it signs no handoff").when(first).unit

    private case class Unreadable(keyId: String) extends RuntimeException(s"unreadable handoff key '$keyId'")

    private def decrypt(response: HandoffKeyResponse): ZIO[Any, Unreadable, OwnHandoffKey] =
      (for
        bytes <- ZIO.attempt(Base64.urlDecode(response.privateKey))
        pkcs8 <- securityService.decryptRsaHybrid(bytes, config.central.privateKey)
        key <- ZIO.attempt(KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8)))
        // The only curve ES256 signs on (RFC 7518 §3.4).
        ec <- ZIO.attempt(key.asInstanceOf[ECPrivateKey])
          .filterOrFail(ec => Curve.forECParameterSpec(ec.getParams) == Curve.P_256)(IllegalArgumentException("not P-256"))
      yield OwnHandoffKey(keyId = response.keyId, privateKey = ec, notAfter = response.notAfter)).mapError(_ => Unreadable(response.keyId))
