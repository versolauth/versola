package versola.oauth.challenge.passkey

import com.yubico.internal.util.JacksonCodecs
import com.yubico.webauthn.data.{
  AuthenticatorSelectionCriteria,
  AuthenticatorTransport as YubicoTransport,
  ByteArray,
  PublicKeyCredential,
  PublicKeyCredentialCreationOptions,
  PublicKeyCredentialDescriptor,
  RelyingPartyIdentity,
  ResidentKeyRequirement,
  UserIdentity,
  UserVerificationRequirement,
}
import com.yubico.webauthn.{
  AssertionRequest,
  CredentialRepository,
  FinishAssertionOptions,
  FinishRegistrationOptions,
  RegisteredCredential,
  RelyingParty,
  StartAssertionOptions,
  StartRegistrationOptions,
}
import versola.auth.model.{AuthenticatorTransport, CredentialDeviceType, CredentialId, PasskeyName, PasskeyRecord}
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.{ClientId, PasskeySettings}
import versola.user.model.UserId
import versola.user.move.DepartureRefusal
import versola.util.http.Observability
import zio.{IO, Runtime, Task, UIO, Unsafe, ZIO, ZLayer}

import java.nio.ByteBuffer
import java.util.UUID
import scala.jdk.CollectionConverters.*
import scala.jdk.OptionConverters.*

/** The serialized state of an in-progress WebAuthn ceremony.
  *
  *   - `request` is the library-encoded ceremony state; persist it and pass it back to the
  *     matching `finish*` call.
  *   - `publicKeyOptions` is the JSON to hand to `navigator.credentials.{create,get}()`.
  */
case class PasskeyCeremony(request: String, publicKeyOptions: String)

/** The outcome of a successful assertion (login) ceremony. */
case class AssertionOutcome(userId: UserId, credentialId: CredentialId, signatureCount: Long)

sealed abstract class WebAuthnError(message: String) extends RuntimeException(message)

object WebAuthnError:
  case class CeremonyFailed(message: String) extends WebAuthnError(message)
  case object AssertionFailed extends WebAuthnError("assertion verification failed")
  case object CredentialNotFound extends WebAuthnError("credential not found on server")
  case object PasskeysNotEnabled extends WebAuthnError("passkeys are not enabled")

  /** The user is leaving this cell or has left it, and the passkey was not written (versolauth/versola#1051): the caller answers as it answers
    * any request about a user who is not served here. */
  case class UserAway(refusal: DepartureRefusal) extends WebAuthnError("the user is not served by this cell")

trait WebAuthnService:
  /** Begin an enrollment ceremony for the given user.
    *
    * `accountName` is what the authenticator's account picker shows as the account (`user.name`): an
    * identifier the person knows, such as the phone number or email they sign in with. `displayName` is the
    * secondary label. The user handle (`user.id`) is derived from `userId` and never from either.
    */
  def startRegistration(
      settings: PasskeySettings,
      userId: UserId,
      accountName: String,
      displayName: String,
  ): IO[WebAuthnError, PasskeyCeremony]

  /** Verify an enrollment response and persist the resulting passkey. Fails with [[WebAuthnError.UserAway]], writing nothing, when the
    * user is leaving this cell or has left it.
    * Looks up the client's passkey settings internally; fails with
    * [[WebAuthnError.PasskeysNotEnabled]] when they are gone, which an administrator can do
    * at any point during a ceremony the user has already started.
    */
  def finishRegistration(
      clientId: ClientId,
      userId: UserId,
      request: String,
      response: String,
      name: Option[PasskeyName],
  ): IO[WebAuthnError, PasskeyRecord]

  /** Begin a passwordless (discoverable) assertion ceremony. */
  def startAssertion(settings: PasskeySettings): IO[WebAuthnError, PasskeyCeremony]

  /** Begin an assertion restricted to the passkeys of one known user (`allowCredentials`), for a
    * step-up where the conversation has already identified who must confirm.
    */
  def startUserAssertion(settings: PasskeySettings, userId: UserId): IO[WebAuthnError, PasskeyCeremony]

  /** Extract the credential id from a raw assertion-response JSON string.
    * Returns `None` if the response cannot be parsed or contains an empty id.
    * Used for pre-flight throttle checks before the full ceremony verification.
    */
  def credentialIdFromResponse(response: String): Task[Option[String]]

  /** The user an assertion response names (its `userHandle`), before anything is verified: enough to ask which cell
    * holds the user, never to accept anything (versolauth/versola#1048). `None` when the response has none or cannot be
    * read. */
  def userFromResponse(response: String): UIO[Option[UserId]]

  /** Verify an assertion response, update usage, and resolve the authenticated user. Fails with [[WebAuthnError.UserAway]] when the
    * usage cannot be written because the user is leaving this cell or has left it. */
  def finishAssertion(settings: PasskeySettings, request: String, response: String): IO[WebAuthnError, AssertionOutcome]

object WebAuthnService:
  def live: ZLayer[PasskeyRepository & OAuthConfigurationService, Nothing, WebAuthnService] =
    ZLayer:
      for
        repository <- ZIO.service[PasskeyRepository]
        configService <- ZIO.service[OAuthConfigurationService]
        runtime <- ZIO.runtime[Any]
      yield Impl(repository, configService, runtime)

  private final class Impl(repository: PasskeyRepository, configService: OAuthConfigurationService, runtime: Runtime[Any]) extends WebAuthnService:

    private val mapper = JacksonCodecs.json()

    private def userIdToHandle(userId: UserId): ByteArray =
      val bb = ByteBuffer.allocate(16)
      bb.putLong(userId.getMostSignificantBits)
      bb.putLong(userId.getLeastSignificantBits)
      new ByteArray(bb.array())

    private def handleToUserId(handle: ByteArray): Either[String, UserId] =
      val b = handle.getBytes
      if b.length != 16 then Left("invalid userHandle length")
      else
        val bb = ByteBuffer.wrap(b)
        Right(UserId(new UUID(bb.getLong, bb.getLong)))

    // webauthn-server-core 2.7.0 only has USB, NFC, BLE, HYBRID, INTERNAL
    private def toYubico(t: AuthenticatorTransport): Option[YubicoTransport] = t match
      case AuthenticatorTransport.Ble => Some(YubicoTransport.BLE)
      case AuthenticatorTransport.Hybrid => Some(YubicoTransport.HYBRID)
      case AuthenticatorTransport.Internal => Some(YubicoTransport.INTERNAL)
      case AuthenticatorTransport.Nfc => Some(YubicoTransport.NFC)
      case AuthenticatorTransport.Usb => Some(YubicoTransport.USB)
      case _ => None // Cable / SmartCard not in 2.7.0

    private def fromYubico(t: YubicoTransport): AuthenticatorTransport = t.getId match
      case "ble" => AuthenticatorTransport.Ble
      case "hybrid" => AuthenticatorTransport.Hybrid
      case "nfc" => AuthenticatorTransport.Nfc
      case "usb" => AuthenticatorTransport.Usb
      case _ => AuthenticatorTransport.Internal

    private def failed(error: Throwable | DepartureRefusal): WebAuthnError = error match
      case refusal: DepartureRefusal => WebAuthnError.UserAway(refusal)
      case failure: Throwable => WebAuthnError.CeremonyFailed(failure.getMessage)

    private def runSync[A](effect: zio.Task[A]): A =
      Unsafe.unsafe { unsafe ?=>
        runtime.unsafe.run(effect).getOrThrowFiberFailure()
      }

    private object CredRepo extends CredentialRepository:
      override def getCredentialIdsForUsername(username: String): java.util.Set[PublicKeyCredentialDescriptor] =
        UserId.parse(username).toOption match
          case None => java.util.Collections.emptySet()
          case Some(uid) =>
            runSync(repository.listByUser(uid)).map: rec =>
              PublicKeyCredentialDescriptor.builder()
                .id(new ByteArray(rec.id))
                .transports(rec.transports.flatMap(toYubico).toSet.asJava)
                .build()
            .toSet.asJava

      override def getUserHandleForUsername(username: String): java.util.Optional[ByteArray] =
        UserId.parse(username).toOption.map(userIdToHandle).toJava

      override def getUsernameForUserHandle(userHandle: ByteArray): java.util.Optional[String] =
        handleToUserId(userHandle).toOption.map(_.toString).toJava

      override def lookup(credentialId: ByteArray, userHandle: ByteArray): java.util.Optional[RegisteredCredential] =
        handleToUserId(userHandle).toOption.flatMap: uid =>
          runSync(repository.findByCredentialIdAndUser(CredentialId(credentialId.getBytes), uid)).map: rec =>
            RegisteredCredential.builder()
              .credentialId(new ByteArray(rec.id))
              .userHandle(userIdToHandle(rec.userId))
              .publicKeyCose(new ByteArray(rec.publicKey))
              .signatureCount(rec.signatureCounter)
              .build()
        .toJava

      override def lookupAll(credentialId: ByteArray): java.util.Set[RegisteredCredential] =
        runSync(repository.findByCredentialId(CredentialId(credentialId.getBytes))).map: rec =>
          RegisteredCredential.builder()
            .credentialId(new ByteArray(rec.id))
            .userHandle(userIdToHandle(rec.userId))
            .publicKeyCose(new ByteArray(rec.publicKey))
            .signatureCount(rec.signatureCounter)
            .build()
        .toSet.asJava

    /** The library looks up the credentials to exclude from a registration by `user.name`. That is now what the
      * person recognises (their phone number, their email), not our key for the user, so for this one ceremony
      * the name given answers for the user's own passkeys: an authenticator that already holds one is not
      * offered a second. Everything else is the shared repository. */
    private def registrationRepo(userId: UserId, accountName: String): CredentialRepository =
      new CredentialRepository:
        private def keyOf(username: String) = if username == accountName then userId.toString else username
        override def getCredentialIdsForUsername(username: String) = CredRepo.getCredentialIdsForUsername(keyOf(username))
        override def getUserHandleForUsername(username: String) = CredRepo.getUserHandleForUsername(keyOf(username))
        override def getUsernameForUserHandle(userHandle: ByteArray) = CredRepo.getUsernameForUserHandle(userHandle)
        override def lookup(credentialId: ByteArray, userHandle: ByteArray) = CredRepo.lookup(credentialId, userHandle)
        override def lookupAll(credentialId: ByteArray) = CredRepo.lookupAll(credentialId)

    private def buildRp(settings: PasskeySettings, repository: CredentialRepository = CredRepo): RelyingParty =
      RelyingParty.builder()
        .identity(RelyingPartyIdentity.builder().id(settings.rpId).name(settings.rpName).build())
        .credentialRepository(repository)
        .origins(settings.origins.toSet.asJava)
        .build()

    private def uvRequirement(uv: String): UserVerificationRequirement = uv.toLowerCase match
      case "required" => UserVerificationRequirement.REQUIRED
      case "discouraged" => UserVerificationRequirement.DISCOURAGED
      case _ => UserVerificationRequirement.PREFERRED

    override def startRegistration(
        settings: PasskeySettings,
        userId: UserId,
        accountName: String,
        displayName: String,
    ): IO[WebAuthnError, PasskeyCeremony] =
      ZIO.attemptBlocking:
        val opts = buildRp(settings, registrationRepo(userId, accountName)).startRegistration(
          StartRegistrationOptions.builder()
            .user(
              UserIdentity.builder()
                .name(accountName)
                .displayName(displayName)
                .id(userIdToHandle(userId))
                .build(),
            )
            .authenticatorSelection(
              AuthenticatorSelectionCriteria.builder()
                .residentKey(ResidentKeyRequirement.REQUIRED)
                .userVerification(uvRequirement(settings.userVerification))
                .build(),
            )
            .build(),
        )
        PasskeyCeremony(
          request = mapper.writeValueAsString(opts),
          publicKeyOptions = opts.toCredentialsCreateJson,
        )
      .mapError(e => WebAuthnError.CeremonyFailed(e.getMessage))

    override def finishRegistration(
        clientId: ClientId,
        userId: UserId,
        request: String,
        response: String,
        name: Option[PasskeyName],
    ): IO[WebAuthnError, PasskeyRecord] =
      for
        settings <- configService.getPasskeySettings(clientId).flatMap:
          case None =>
            // Settings can be disabled for the client while a ceremony is in flight (an
            // enrollment ticket stays usable for five minutes, and the login flow's step
            // lasts as long as the user takes), so this is a stale ceremony rather than a
            // broken invariant: fail typed, the way both callers already handle.
            Observability.setError("passkeys_not_enabled") *>
              ZIO.fail(WebAuthnError.PasskeysNotEnabled)
          case Some(s) => ZIO.succeed(s)
        now <- zio.Clock.instant
        record <- ZIO.attemptBlocking:
          val creationOptions = mapper.readValue(request, classOf[PublicKeyCredentialCreationOptions])
          val credential = PublicKeyCredential.parseRegistrationResponseJson(response)
          val result = buildRp(settings).finishRegistration(
            FinishRegistrationOptions.builder().request(creationOptions).response(credential).build(),
          )
          val transports = result.getKeyId.getTransports.toScala
            .map(_.asScala.toList.map(fromYubico))
            .getOrElse(Nil)
          PasskeyRecord(
            id = CredentialId(result.getKeyId.getId.getBytes),
            userId = userId,
            publicKey = result.getPublicKeyCose.getBytes,
            signatureCounter = result.getSignatureCount,
            deviceType = if result.isBackupEligible then CredentialDeviceType.MultiDevice else CredentialDeviceType.SingleDevice,
            backedUp = result.isBackedUp,
            backupEligible = result.isBackupEligible,
            transports = transports,
            attestationObject = Some(credential.getResponse.getAttestationObject.getBytes),
            clientDataJson = Some(credential.getResponse.getClientDataJSON.getBytes),
            aaguid = Some(result.getAaguid.getBytes),
            name = name,
            lastUsedAt = None,
            createdAt = now,
            updatedAt = now,
          )
        .mapError(e => WebAuthnError.CeremonyFailed(e.getMessage))
        _ <- repository.insert(record).mapError(failed)
      yield record

    override def startAssertion(settings: PasskeySettings): IO[WebAuthnError, PasskeyCeremony] =
      ZIO.attemptBlocking:
        // Discoverable assertion is passwordless login that stands in for every primary factor, so the
        // passkey must itself be multi-factor: user verification is always required, ignoring the
        // configurable setting (which only relaxes UV for the post-auth enrollment ceremony).
        val assertionRequest = buildRp(settings).startAssertion(
          StartAssertionOptions.builder()
            .userVerification(UserVerificationRequirement.REQUIRED)
            .build(),
        )
        PasskeyCeremony(
          request = mapper.writeValueAsString(assertionRequest),
          publicKeyOptions = assertionRequest.toCredentialsGetJson,
        )
      .mapError(e => WebAuthnError.CeremonyFailed(e.getMessage))

    override def startUserAssertion(settings: PasskeySettings, userId: UserId): IO[WebAuthnError, PasskeyCeremony] =
      ZIO.attemptBlocking:
        // The user is known, so the allowed credentials are listed and finishAssertion binds the
        // ceremony to that user. User verification is required for the same reason as in
        // startAssertion: the passkey stands in for every other factor.
        val assertionRequest = buildRp(settings).startAssertion(
          StartAssertionOptions.builder()
            .username(userId.toString)
            .userVerification(UserVerificationRequirement.REQUIRED)
            .build(),
        )
        PasskeyCeremony(
          request = mapper.writeValueAsString(assertionRequest),
          publicKeyOptions = assertionRequest.toCredentialsGetJson,
        )
      .mapError(e => WebAuthnError.CeremonyFailed(e.getMessage))

    override def credentialIdFromResponse(response: String): Task[Option[String]] =
      ZIO.attempt(PublicKeyCredential.parseAssertionResponseJson(response))
        .map(c => Some(c.getId.getBase64Url()).filter(_.nonEmpty))
        .orElse(ZIO.succeed(None))

    override def userFromResponse(response: String): UIO[Option[UserId]] =
      ZIO.attempt(PublicKeyCredential.parseAssertionResponseJson(response))
        .map(_.getResponse.getUserHandle.toScala.flatMap(handleToUserId(_).toOption))
        .orElseSucceed(None)

    override def finishAssertion(
        settings: PasskeySettings,
        request: String,
        response: String,
    ): IO[WebAuthnError, AssertionOutcome] =
      for
        now <- zio.Clock.instant
        outcome <- ZIO.attemptBlocking:
          val assertionRequest = mapper.readValue(request, classOf[AssertionRequest])
          val credential = PublicKeyCredential.parseAssertionResponseJson(response)
          if CredRepo.lookupAll(credential.getId).isEmpty then throw WebAuthnError.CredentialNotFound
          val result = buildRp(settings).finishAssertion(
            FinishAssertionOptions.builder().request(assertionRequest).response(credential).build(),
          )
          if !result.isSuccess then throw WebAuthnError.AssertionFailed
          val userId = handleToUserId(result.getCredential.getUserHandle)
            .getOrElse(throw WebAuthnError.CeremonyFailed("invalid userHandle in assertion result"))
          AssertionOutcome(
            userId = userId,
            credentialId = CredentialId(result.getCredential.getCredentialId.getBytes),
            signatureCount = result.getSignatureCount,
          )
        .mapError:
          case e: WebAuthnError => e
          case e => WebAuthnError.CeremonyFailed(e.getMessage)
        updated <- repository
          .updateUsage(outcome.credentialId, outcome.userId, outcome.signatureCount, now)
          .mapError(failed)
        _ <- ZIO.unless(updated):
          repository
            .findByCredentialIdAndUser(outcome.credentialId, outcome.userId)
            .mapError(e => WebAuthnError.CeremonyFailed(e.getMessage))
            .flatMap:
              case Some(_) => ZIO.fail(WebAuthnError.AssertionFailed)
              case None => ZIO.fail(WebAuthnError.CredentialNotFound)
      yield outcome
