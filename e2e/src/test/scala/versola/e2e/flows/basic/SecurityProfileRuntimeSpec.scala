package versola.e2e.flows.basic

import versola.e2e.support.{*, given}
import zio.*
import zio.http.Status
import zio.json.*
import zio.test.*

/** Security profile (#353) at the endpoints of auth: what a public client may do on a `standard` tenant, and that the
  * profile is read when a request arrives, not when the client was registered.
  *
  * The second test needs a state central's API cannot produce: it refuses a public client under FAPI 2.0, and refuses
  * to switch a tenant to FAPI 2.0 while one exists. The client is therefore registered under `standard` and the profile
  * is written straight into central's database ([[CentralDatabase]], which reads `E2E_CENTRAL_DB_URL` and has no
  * default), the way a deployment that predates the profile would have it. Run it only against the stack's own Postgres.
  */
object SecurityProfileRuntimeSpec extends E2ESpec:

  /** RFC 6749 §5.2 error body, of which only the code is asserted on. */
  private case class OAuthError(error: String) derives JsonDecoder

  private def errorCode(body: String): Option[String] =
    body.fromJson[OAuthError].toOption.map(_.error)

  /** A login to `clientId`, left at the authorization code: its holder has only to redeem it. */
  private def authorizationCode(auth: OAuthClient, s: Flows.Setup, clientId: String): Task[(String, String)] =
    for
      authorize <- auth.authorize(clientId = Some(clientId), redirectUri = Some(s.redirectUri)).assertChallengeRedirect
      cookie <- ZIO.fromOption(authorize.conversationCookie).orElseFail(RuntimeException("No conversation cookie"))
      challenge <- auth.getChallenge(cookie).assertStep(ConversationStep.Credential)
      code <- auth.submitLoginPassword(cookie, s.login.getOrElse(""), s.password, challenge.csrf).assertRedirect(auth, cookie)
    yield (code, authorize.verifier)

  private def redeem(auth: OAuthClient, s: Flows.Setup, clientId: String, code: String, verifier: String): Task[TokenResult] =
    auth.token(code, verifier, clientId = Some(clientId), clientSecret = Some(""), redirectUri = Some(s.redirectUri))

  def spec = suite("Security profile at runtime")(
    // RFC 7009 §2.1: a public client may revoke only what was issued to it.
    test("a public client of a standard tenant gets a token, revokes it, and cannot have it revoked by another client") {
      for
        (s, auth) <- setup(Flows.Id.LoginPassword)
        clientId <- auth.registerPublicClient(s.redirectUri)
        (code, verifier) <- authorizationCode(auth, s, clientId)
        issued <- redeem(auth, s, clientId, code, verifier).flatMap(_.success)
        byOther <- auth.revoke(issued.accessToken, s.clientId, s.clientSecret)
        byOwner <- auth.revoke(issued.accessToken, clientId, "")
      yield assertTrue(byOwner.status == Status.Ok, byOther.status == Status.Unauthorized)
    },
    // Everything each endpoint needs -- a code never redeemed, an access token -- is obtained while the tenant is still
    // `standard`, and the client is shown admitted there, so a 401 afterwards can only be the profile check: client
    // authentication comes before any grant is read.
    //
    // `/introspect` is the exception to "only the profile": it demands a secret of every caller, so a public client is
    // refused there under `standard` as well and its 401 is not evidence of the profile rule. It is asserted because the
    // endpoint must refuse in both.
    test("a public client of a tenant moved to fapi2 is refused with invalid_client at /token, /par, /introspect and /revoke") {
      for
        (s, auth) <- setup(Flows.Id.LoginPassword)
        clientId <- CentralApi.id("e2e-public")
        outcome <- SecurityProfiles.withTenant(auth.central, "standard"): tenantId =>
          (
            for
              _ <- auth.registerClient(
                clientId,
                "Public client of a tenant moved to fapi2",
                Set(s.redirectUri),
                tenantId = tenantId,
                authFlow = Some(Flows.loginPasswordAuthFlow),
                authMethod = "none",
              ).success
              _ <- auth.syncConfiguration()
              (usedCode, usedVerifier) <- authorizationCode(auth, s, clientId)
              (heldCode, heldVerifier) <- authorizationCode(auth, s, clientId)
              issued <- redeem(auth, s, clientId, usedCode, usedVerifier).flatMap(_.success)
              admitted <- auth.pushAuthorization(clientId, "", s.redirectUri)

              // Central's API would refuse this switch while the client exists.
              _ <- CentralDatabase.setSecurityProfile(tenantId, "fapi2")
              _ <- SecurityProfiles.awaitProfile(auth.central, tenantId, "fapi2")
              _ <- auth.syncConfiguration()

              token <- redeem(auth, s, clientId, heldCode, heldVerifier).flatMap:
                case TokenResult.Failure(response, body) => ZIO.succeed(response.status -> errorCode(body))
                case _: TokenResult.Success => ZIO.fail(RuntimeException("/token admitted a public client of a fapi2 tenant"))
              par <- auth.pushAuthorization(clientId, "", s.redirectUri).flatMap:
                case PushedAuthorizationResult.Failure(response, _, error) => ZIO.succeed(response.status -> error)
                case _: PushedAuthorizationResult.Success => ZIO.fail(RuntimeException("/par admitted a public client of a fapi2 tenant"))
              introspect <- auth.introspect(issued.accessToken, clientId = Some(clientId), clientSecret = Some("")).flatMap:
                case IntrospectResult.Failure(response, body) => ZIO.succeed(response.status -> errorCode(body))
                case _: IntrospectResult.Success => ZIO.fail(RuntimeException("/introspect admitted a public client of a fapi2 tenant"))
              revoke <- auth.revoke(issued.accessToken, clientId, "").flatMap: response =>
                response.body.asString.map(body => response.status -> errorCode(body))
            yield (admitted.response.status, token, par, introspect, revoke)
          ).ensuring(auth.central.delete("/configuration/clients", "clientId" -> clientId).ignore)
        (admitted, token, par, introspect, revoke) = outcome
      yield assertTrue(admitted == Status.Created).label("/par admitted the public client while its tenant was on standard") &&
        assertTrue(token == (Status.Unauthorized, Some("invalid_client"))).label("/token") &&
        assertTrue(par == (Status.Unauthorized, Some("invalid_client"))).label("/par") &&
        assertTrue(introspect == (Status.Unauthorized, Some("invalid_client"))).label("/introspect") &&
        assertTrue(revoke == (Status.Unauthorized, Some("invalid_client"))).label("/revoke")
    },
  )
