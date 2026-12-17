package versola.edge.nativeapp

import versola.util.{Base64, SecurityService}
import zio.json.{DecoderOps, EncoderOps, JsonCodec, jsonField}
import zio.{IO, Task, ZIO}

import java.nio.charset.StandardCharsets
import javax.crypto.SecretKey

/** Everything edge would have kept in a login record for a native app, sealed so that edge keeps
  * nothing: the app carries the blob from `/native/start` to `/native/complete` and can neither
  * read nor alter it (AES-256-GCM under a key only this edge holds).
  *
  * It must never be logged. A blob can be presented again until it expires; what bounds that is
  * auth, which accepts a `request_uri` and an authorization code once.
  *
  * @param expiresAt epoch seconds
  */
final case class NativeBlob(
    @jsonField("v") version: Int,
    @jsonField("cid") clientId: String,
    @jsonField("pv") codeVerifier: String,
    @jsonField("st") state: String,
    jkt: String,
    @jsonField("ru") redirectUri: String,
    @jsonField("exp") expiresAt: Long,
) derives JsonCodec

object NativeBlob:
  val CurrentVersion = 1

  /** Why a blob could not be opened is deliberately not said: whoever presents one learns
    * nothing about which check it failed. */
  case object Unreadable

  /** URL-safe text, ready to be handed to the app. */
  def seal(blob: NativeBlob, key: SecretKey, securityService: SecurityService): Task[String] =
    securityService
      .encryptAes256(blob.toJson.getBytes(StandardCharsets.UTF_8), key)
      .map(Base64.urlEncode)

  /** The blob `seal` produced under the same key. Bad encoding, a failed authentication tag,
    * a foreign key, malformed JSON and an unknown version are all [[Unreadable]]. */
  def open(value: String, key: SecretKey, securityService: SecurityService): IO[Unreadable.type, NativeBlob] =
    val decoded =
      for
        encrypted <- ZIO.attempt(Base64.urlDecode(value))
        plain <- securityService.decryptAes256(encrypted, key)
        blob <- ZIO.fromEither(String(plain, StandardCharsets.UTF_8).fromJson[NativeBlob]).mapError(IllegalArgumentException(_))
      yield blob
    decoded.orElseFail(Unreadable).filterOrFail(_.version == CurrentVersion)(Unreadable)
