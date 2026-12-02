package versola.oauth.handoff

import com.nimbusds.jose.jwk.Curve
import versola.oauth.client.CentralSyncTokenService
import versola.util.{Base64, CacheSource, CoreConfig, SecurityService}
import zio.http.Request
import zio.json.JsonCodec
import zio.json.ast.Json
import zio.{Task, URLayer, ZIO, ZLayer}

import java.security.KeyFactory
import java.security.interfaces.ECPrivateKey
import java.security.spec.PKCS8EncodedKeySpec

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
  /** What this cell signs its seals with: the private key central made for it, and the `kid` its public half is listed under. */
  final case class OwnHandoffKey(keyId: String, privateKey: ECPrivateKey):
    // Never printed, whatever is done with the value that holds it.
    override def toString: String = s"OwnHandoffKey($keyId)"

  /** @param handoffKey `None` for an auth that is no cell, a cell central has no key for, and a key that could not be read */
  final case class Cells(cells: Vector[CellInfo], handoffKey: Option[OwnHandoffKey])

  val live: URLayer[CoreConfig & CentralSyncTokenService & SecurityService, CellSyncClient] =
    ZLayer.fromFunction(Impl(_, _, _))

  /** @param privateKey base64url of the PKCS#8 bytes of the key, encrypted to the key the caller proved itself with */
  private case class HandoffKeyResponse(keyId: String, privateKey: String) derives JsonCodec

  private case class CellsResponse(cells: Vector[CellInfo], handoffKey: Option[HandoffKeyResponse]) derives JsonCodec

  class Impl(config: CoreConfig, centralSyncTokenService: CentralSyncTokenService, securityService: SecurityService) extends CellSyncClient:
    private val CellsURL = config.central.url / "configuration" / "cells" / "sync"

    override def getAll: Task[Cells] =
      for
        response <- ZIO.scoped:
          centralSyncTokenService.syncRequest(Request.get(CellsURL))
            .flatMap(_.body.asJsonFromCodec[CellsResponse])
        // A key that cannot be read is no key: the cells and the keys of the others are still good, and this cell cannot hand a
        // sign-in over until central serves one it can read. The kid is named, the key and the cause's message are not.
        own <- response.handoffKey match
          case None => ZIO.none
          case Some(published) =>
            decrypt(published).asSome.catchAll: unreadable =>
              ZIO.logWarning(
                s"Could not read the handoff key central published for this cell (kid '${unreadable.keyId}'): it signs no handoff",
              ).as(None)
      yield Cells(cells = response.cells, handoffKey = own)

    private case class Unreadable(keyId: String) extends RuntimeException(s"unreadable handoff key '$keyId'")

    private def decrypt(response: HandoffKeyResponse): ZIO[Any, Unreadable, OwnHandoffKey] =
      (for
        bytes <- ZIO.attempt(Base64.urlDecode(response.privateKey))
        pkcs8 <- securityService.decryptRsaHybrid(bytes, config.central.privateKey)
        key <- ZIO.attempt(KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8)))
        // The only curve ES256 signs on (RFC 7518 §3.4).
        ec <- ZIO.attempt(key.asInstanceOf[ECPrivateKey])
          .filterOrFail(ec => Curve.forECParameterSpec(ec.getParams) == Curve.P_256)(IllegalArgumentException("not P-256"))
      yield OwnHandoffKey(keyId = response.keyId, privateKey = ec)).mapError(_ => Unreadable(response.keyId))
