package versola.oauth.conversation

import versola.auth.TestEnvConfig
import versola.auth.model.OtpCode
import versola.oauth.authorize.AuthorizationResponseService
import versola.oauth.authorize.model.ResponseMode
import versola.oauth.client.OAuthConfigurationService
import versola.oauth.client.model.*
import versola.oauth.conversation.ConversationRenderService.StepView
import versola.oauth.conversation.model.*
import versola.oauth.handoff.CellHandoff
import versola.oauth.jwks.JwksService
import versola.oauth.model.{AuthorizationCode, CodeChallenge, CodeChallengeMethod, ConversationCookie, SessionCookie, State, UserAgentData}
import versola.oauth.session.model.{ClientEntry, PublicSessionId, SessionId, SessionInfo, SessionRecord, UserAgentDetails, UserAgentId}
import versola.user.model.UserId
import versola.util.*
import versola.util.http.Observability
import versola.util.theme.{Background, BrandColor, Mode, Shape, Surface, ThemeCss, ThemeOverrides, ThemeTokens}
import zio.*
import zio.http.*
import zio.json.*
import zio.json.ast.Json
import zio.logging.logContext
import zio.test.*

import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID

object ConversationRenderServiceSpec extends UnitSpecBase:

  private val tenantId = TenantId("tenant-1")
  private val clientId = ClientId("client-1")
  private val redirectUri = URL.decode("https://example.com/callback").toOption.get
  private val testUserAgentId = UserAgentId(UUID.randomUUID())

  private val clientRecord = OAuthClientRecord(
    id = clientId,
    tenantId = tenantId,
    clientName = Map("en" -> "Test Client"),
    redirectUris = Set("https://example.com/callback"),
    scope = Set(ScopeToken("read")),
    secret = None,
    previousSecret = None,
    accessTokenTtl = 1.hour,
    refreshTokenTtl = 30.days,
    theme = "custom-theme",
    authFlow = None,
    otpTemplateId = "default",
    frontChannelLogoutUri = None,
    frontChannelLogoutSessionRequired = false,
    backChannelLogoutUri = None,
    logoUri = None,
    policyUri = None,
    tosUri = None,
    consentFlow = None,
    dpopBoundAccessTokens = false,
    dpopSigningAlgs = Set.empty,
    dpopMinRsaKeySize = None,
    authMethod = AuthMethod.client_secret,
    mtlsAuth = None,
    certificateBoundAccessTokens = false,
    jwks = None,
    requireSignedRequestObject = false,
    requirePushedAuthorizationRequests = false,
    themeOverrides = None,
    applicationType = ApplicationType.web,
  )

  private val theme = ThemeRecord("custom-theme", ".body { color: red; }", Some(tenantId), tokens = None)
  // The default theme is an ordinary token theme; the foundation stylesheet comes from ThemeCss.baseStylesheet, not from it.
  private val defaultTheme = ThemeRecord("default", "", None, Some(ThemeTokens(base = "versola", overrides = None, variables = None)))
  private val base = ThemeCss.baseStylesheet

  private val locales = Locales(default = "en", locales = Vector(LocaleRecord("en", "English")))

  private val formRecord = FormRecord(
    id = "credential",
    version = 1,
    active = true,
    style = "#form { margin: 0; }",
    jsSource = None,
    jsCompiled = Some("console.log('init');"),
    localizations = Map(
      "en" -> Map("page_title" -> "Sign In Test", "login_label" -> "Email"),
      "fr" -> Map("page_title" -> "Connexion", "login_label" -> "Email"),
    ),
    properties = Vector.empty,
  )

  private val conversationRecord = ConversationRecord(
    clientId = clientId,
    redirectUri = redirectUri,
    scope = Set(ScopeToken("read")),
    codeChallenge = Some(CodeChallenge("a" * 43)),
    codeChallengeMethod = Some(CodeChallengeMethod.S256),
    state = Some(State("test-state")),
    userId = None,
    credential = None,
    step = ConversationStep.Credential(List(PrimaryCredential.email), true, false),
    requestedClaims = None,
    uiLocales = Some(List("en")),
    nonce = None,
    responseType = zio.prelude.NonEmptySet(versola.oauth.authorize.model.ResponseTypeEntry.Code),
    responseMode = versola.oauth.authorize.model.ResponseMode.Query,
    userEmail = None,
    userPhone = None,
    userLogin = None,
    userClaims = None,
    authFlow = AuthFlow.default,
    registrationFlow = None,
    registrationStep = None,
    userAgent = None,
    userAgentCookie = None,
    version = 1,
    amr = Map.empty,
    needsPasswordChange = false,
    targetAcr = None,
    csrfToken = "test-csrf",
    priorSessionId = None,
    resources = Nil,
    authorizationDetails = None,
    grantedScope = None,
    promptConsent = false,
    dpopJkt = None,
  )

  private val consentScope = ScopeRecord(
    scope = ScopeToken("profile"),
    description = Map("en" -> "Profile", "fr" -> "Profil"),
    claims = Vector(
      ClaimRecord(Claim("email"), Map("en" -> "Email address", "fr" -> "Adresse e-mail")),
    ),
  )

  private val consentRecord = conversationRecord.copy(
    step = ConversationStep.Consent(Set(ScopeToken("profile")), allowPartial = false),
  )

  private val consentLocales = Locales(
    default = "en",
    locales = Vector(LocaleRecord("en", "English"), LocaleRecord("fr", "French")),
  )

  class Env:
    val configuration = stub[OAuthConfigurationService]
    val jwksService = stub[JwksService]
    val responseService = AuthorizationResponseService.Impl(TestEnvConfig.coreConfig, configuration, jwksService)
    // Nothing offered unless a case says so, which is how every page was drawn before there were alternatives.
    val codeAlternatives = stub[CodeAlternativeService]
    codeAlternatives.available.returns(_ => ZIO.succeed(Nil))
    val service = ConversationRenderService.Impl(TestEnvConfig.coreConfig, configuration, jwksService, responseService, codeAlternatives)

  private def renderOtp(env: Env, record: ConversationRecord) =
    for
      _ <- env.configuration.find.succeedsWith(Some(clientRecord))
      _ <- env.configuration.getTheme.succeedsWith(Some(theme))
      _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "otp")))
      _ <- env.configuration.getLocales.succeedsWith(locales)
      _ <- env.configuration.getTenantLogo.succeedsWith(None)
      _ <- env.configuration.getOtpSettings.succeedsWith(OtpSettings(6, 60))
      response <- env.service.renderStep(record, None)
      body <- response.body.asString
    yield body
  private val sentStep = ConversationStep.Otp(None, 1, 0, 0, false, 0, None)

  // The page rendered with the client's theme set to the given one and the default theme as the base.
  private def rendered(tokenTheme: ThemeRecord, client: OAuthClientRecord = clientRecord) =
    val env = Env()
    for
      _ <- env.configuration.find.succeedsWith(Some(client))
      _ = env.configuration.getTheme.returns(id => ZIO.succeed(if id == "default" then Some(defaultTheme) else Some(tokenTheme)))
      _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
      _ <- env.configuration.getLocales.succeedsWith(locales)
      _ <- env.configuration.getTenantLogo.succeedsWith(None)
      _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
      _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
      response <- env.service.renderStep(conversationRecord, None)
      body <- response.body.asString
    yield body

  // The page for a step, rendered with the given client record, locales and conversation record.
  private def page(
      record: ConversationRecord,
      client: Option[OAuthClientRecord] = Some(clientRecord),
      locales: Locales = locales,
      formId: String = "credential",
      form: FormRecord = formRecord,
  ) =
    val env = Env()
    for
      _ <- env.configuration.find.succeedsWith(client)
      _ <- env.configuration.getTheme.succeedsWith(Some(theme))
      _ <- env.configuration.getForm.succeedsWith(Some(form.copy(id = formId)))
      _ <- env.configuration.getLocales.succeedsWith(locales)
      _ <- env.configuration.getTenantLogo.succeedsWith(None)
      _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
      _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
      _ <- env.configuration.getScopes.succeedsWith(Vector.empty)
      response <- env.service.renderStep(record, None)
      body <- response.body.asString
    yield body

  private val ownOverrides =
    ThemeOverrides(brand = BrandColor.parse("#112233").toOption, surface = Some(Surface.bold), shape = None, mode = None, background = None)
  private val withOverrides = clientRecord.copy(themeOverrides = Some(ownOverrides))
  private val fintechTheme = theme.copy(css = ".custom { top: 0; }", tokens = Some(ThemeTokens(base = "fintech", overrides = None, variables = None)))

  // The same rule on each caller of the theme: the client the page is for, when it is known, brings its overrides;
  // when it is not (removed since, or never named) the page is the theme's own and nothing fails.
  private val pages: List[(String, String, (ConversationRenderService, Option[ClientId]) => Task[Response])] = List(
    ("renderStep", "credential", (service, _) => service.renderStep(conversationRecord, None)),
    (
      "renderExpired",
      "conversation-expired",
      (service, id) =>
        service.renderExpired(id.getOrElse(clientId), redirectUri.encode, None, ResponseMode.Query, None),
    ),
    (
      "renderServiceUnavailable",
      "service-unavailable",
      (service, id) =>
        service.renderServiceUnavailable(id.getOrElse(clientId), redirectUri.encode, None, ResponseMode.Query, None),
    ),
    (
      "renderAccount",
      "auth-settings",
      (service, id) =>
        service.renderAccount(
          id.getOrElse(clientId),
          StepView.AccountSettings(user = None, sessions = Nil, passkeys = Nil, passkeysEnabled = true, hasPassword = false, passwordRegex = ".*"),
          None,
        ),
    ),
    (
      "renderLogoutConfirm",
      "confirm-logout",
      (service, id) =>
        service.renderLogoutConfirm(
          SessionInfo(
            MAC(Array.fill(32)(1.toByte)),
            SessionRecord(
              userId = UserId(UUID.randomUUID()),
              clients = id.toList.map(ClientEntry(_, Instant.EPOCH)),
              userAgentId = testUserAgentId,
              createdAt = Instant.EPOCH,
              amr = Map.empty,
              publicId = PublicSessionId("public-session-3"),
              expiresAt = Instant.EPOCH,
            ),
          ),
          "csrf-token",
          None,
          None,
          None,
        ),
    ),
    ("renderLogout", "signed-out", (service, id) => service.renderLogout(Nil, None, None, None, id)),
  )

  // What the page says, with `client` as what the configuration knows of the client (None: nothing).
  private def pageOf(formId: String, client: Option[OAuthClientRecord], knownId: Option[ClientId])(
      render: (ConversationRenderService, Option[ClientId]) => Task[Response],
  ) =
    val env = Env()
    for
      _ <- env.configuration.find.succeedsWith(client)
      _ = env.configuration.getTheme.returns(id => ZIO.succeed(if id == "default" then Some(defaultTheme) else Some(theme)))
      _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = formId)))
      _ <- env.configuration.getLocales.succeedsWith(locales)
      _ <- env.configuration.getTenantLogo.succeedsWith(None)
      _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
      _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
      response <- render(env.service, knownId)
      body <- response.body.asString
    yield (response.status, body)

  private val themedPageTests: List[Spec[Any, Any]] =
    pages.flatMap { (name, formId, render) =>
      List(
        test(s"$name puts them after the theme's CSS") {
          pageOf(formId, Some(withOverrides), Some(clientId))(render).map: (status, body) =>
            assertTrue(
              status == Status.Ok,
              body.contains("--brand:#112233;"),
              body.indexOf(".body { color: red; }") < body.indexOf("--brand:#112233;"),
            )
        },
        test(s"$name applies the visitor's colour scheme once, after the style block and without any configuration in it") {
          pageOf(formId, Some(withOverrides), Some(clientId))(render).map: (status, body) =>
            val script = ConversationRenderService.SchemeScript
            def count(text: String) = body.sliding(text.length).count(_ == text)
            assertTrue(
              status == Status.Ok,
              count(script) == 1,
              body.indexOf("</style>") < body.indexOf(script),
              // read before the form's own script, which is the only place the configuration is written
              body.indexOf(script) < body.indexOf("window.__VERSOLA_FORM__"),
              !script.contains("csrf"),
              !script.contains("--brand"),
              !script.contains("client"),
            )
        },
        test(s"$name shows the theme as it is when the configuration does not know the client") {
          pageOf(formId, None, Some(clientId))(render).map: (status, body) =>
            assertTrue(status == Status.Ok, !body.contains("--brand:#112233;"), body.contains(base))
        },
      )
    } :+ test("renderLogout shows the theme as it is when no client is known") {
      pageOf("signed-out", Some(withOverrides), None)((service, id) => service.renderLogout(Nil, None, None, None, id)).map: (status, body) =>
        assertTrue(status == Status.Ok, !body.contains("--brand:#112233;"))
    }

  // Every <style> the page opens is closed once and by the page itself: injected text that closed one early would add a closer.
  private def styleBlocksAreBalanced(body: String): Boolean =
    def count(tag: String) = body.sliding(tag.length).count(_ == tag)
    count("<style") > 0 && count("<style") == count("</style>")

  def spec = suite("ConversationRenderService")(
    suite("renderStep")(
      test("renders HTML with theme and form") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
          response <- env.service.renderStep(conversationRecord, None)
          body <- response.body.asString
          faviconSvg = """<link rel="icon" href="data:image/svg\+xml;base64,([^"]+)">""".r
            .findFirstMatchIn(body)
            .map(matchValue => String(java.util.Base64.getDecoder.decode(matchValue.group(1)), StandardCharsets.UTF_8))
        yield assertTrue(response.status == Status.Ok) &&
          assertTrue(response.header(Header.ContentType).exists(_.mediaType == MediaType.text.html)) &&
          assertTrue(body.contains("Sign In Test")) &&
          assertTrue(body.contains(".body { color: red; }")) &&
          assertTrue(body.contains("#form { margin: 0; }")) &&
          assertTrue(body.contains("window.__VERSOLA_FORM__ =")) &&
          assertTrue(body.contains("console.log('init');")) &&
          assertTrue(body.contains("<link rel=\"icon\" href=\"data:image/svg+xml;base64,")) &&
          assertTrue(faviconSvg.exists(_.contains("<rect width=\"64\" height=\"64\" rx=\"14\" fill=\"#faf9f7\"/>")))
      },
      test("renders the tenant logo pair as the favicons and safely in the form config") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(Some(TenantLogo("https://acme.test/light.svg?a=1&b=2", "https://acme.test/dark.svg")))
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
          response <- env.service.renderStep(conversationRecord, None)
          body <- response.body.asString
        yield assertTrue(
          body.contains("""<link rel="icon" href="https://acme.test/light.svg?a=1&amp;b=2" media="(prefers-color-scheme: light)">"""),
          body.contains("""<link rel="icon" href="https://acme.test/dark.svg" media="(prefers-color-scheme: dark)">"""),
          body.contains(""""logo":{"light":"https://acme.test/light.svg?a=1\u0026b=2","dark":"https://acme.test/dark.svg"}"""),
        )
      },
      test("escapes form config JSON so a logo cannot terminate its script element") {
        val env = Env()
        val maliciousLogo = "https://acme.test/logo.svg?</script><script>alert(1)</script>"
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(Some(TenantLogo(maliciousLogo, maliciousLogo)))
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
          response <- env.service.renderStep(conversationRecord, None)
          body <- response.body.asString
        yield assertTrue(
          !body.contains("</script><script>alert(1)</script>"),
          body.contains("\\u003c/script\\u003e\\u003cscript\\u003ealert(1)"),
        )
      },
      test("escapes injected markup so it cannot close the script or style blocks") {
        val env = Env()
        val hostileTheme = theme.copy(css = ".body { color: red; }</style><script>alert(1)</script>")
        val hostileForm = formRecord.copy(
          style = "#form { margin: 0; }</style>",
          localizations = Map("en" -> Map("page_title" -> "</script><script>alert(2)</script>", "login_label" -> "Email")),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(hostileTheme))
          _ <- env.configuration.getForm.succeedsWith(Some(hostileForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderStep(conversationRecord, None)
          body <- response.body.asString
        yield
          // The page owns exactly one <style> and three <script> blocks (the colour scheme script, the configuration, the form); any extra closing tag
          // means injected text ended one of them early.
          assertTrue(styleBlocksAreBalanced(body)) &&
            assertTrue(body.sliding("</script>".length).count(_ == "</script>") == 3) &&
            assertTrue(body.contains("\\3c /style>")) &&
            assertTrue(body.contains("&lt;/script&gt;")) &&
            assertTrue(body.contains("\\u003c/script\\u003e"))
      },
      suite("what the form is told about the client, the languages and the signed-in user")(
        test("a partner's app is announced with its name and logo") {
          val partner = clientRecord.copy(
            logoUri = Some("https://acme.test/app.svg"),
            consentFlow = Some(ConsentFlow(allowPartial = true, rememberDuration = None, requiredScopes = Set.empty, offlineAccessOptional = false)),
          )
          page(conversationRecord, client = Some(partner)).map: body =>
            assertTrue(
              body.contains(""""client":{"name":"Test Client","names":{"en":"Test Client"},"logo":"https://acme.test/app.svg","partner":true}"""),
            )
        },
        test("an app of the identity provider's own, which has no consent flow, is not a partner") {
          page(conversationRecord).map(body =>
            assertTrue(body.contains(""""client":{"name":"Test Client","names":{"en":"Test Client"},"partner":false}""")),
          )
        },
        test("the client's names in every language travel with the one picked for the first render") {
          val named = clientRecord.copy(clientName = Map("en" -> "Shop", "pt" -> "Loja", "PT-br" -> "Loja BR"))
          page(conversationRecord.copy(uiLocales = Some(List("pt-BR"))), client = Some(named)).map: body =>
            assertTrue(
              body.contains(""""name":"Loja BR""""),
              body.contains(""""names":{"""),
              body.contains(""""en":"Shop""""),
              body.contains(""""PT-br":"Loja BR""""),
            )
        },
        test("a client name is picked by exact locale ignoring case, then without the region, then the default, then any entry") {
          def picked(names: Map[String, String], requested: String) =
            page(conversationRecord.copy(uiLocales = Some(List(requested))), client = Some(clientRecord.copy(clientName = names)))
              .map(body => """"client":\{"name":"([^"]*)"""".r.findFirstMatchIn(body).map(_.group(1)))
          for
            exact <- picked(Map("en" -> "Shop", "pt-BR" -> "Loja BR", "pt" -> "Loja"), "PT-br")
            language <- picked(Map("en" -> "Shop", "pt" -> "Loja"), "pt-BR")
            default <- picked(Map("en" -> "Shop", "de" -> "Laden"), "fr")
            any <- picked(Map("de" -> "Laden"), "fr")
          yield assertTrue(exact.contains("Loja BR"), language.contains("Loja"), default.contains("Shop"), any.contains("Laden"))
        },
        test("a client name is cut by code points, so an emoji at the limit is whole") {
          val emoji = "\uD83D\uDE00"
          val long = clientRecord.copy(clientName = Map("en" -> ("a" * 99 + emoji + "tail")))
          page(conversationRecord, client = Some(long)).map: body =>
            assertTrue(
              body.contains(""""name":"""" + "a" * 99 + emoji + """""""),
              !body.contains("tail"),
            )
        },
        test("a client name loses newlines and bidi override and zero-width characters") {
          val hostile = clientRecord.copy(clientName = Map("en" -> "Sh\u202Eop\n\r\u200B\u2066x\u0007", "de" -> "\u202E\n"))
          page(conversationRecord, client = Some(hostile)).map: body =>
            assertTrue(
              body.contains(""""name":"Shopx""""),
              body.contains(""""names":{"en":"Shopx"}"""),
              !body.contains("202E") && !body.contains("202e"),
            )
        },
        test("the consent step carries the client's names, cleaned and in every language") {
          val named = clientRecord.copy(clientName = Map("en" -> "Shop", "fr" -> "Bou\u202Etique"))
          page(consentRecord, client = Some(named), formId = "consent").map: body =>
            assertTrue(body.contains(""""clientName":"Shop""""), body.contains(""""clientNames":{"en":"Shop","fr":"Boutique"}"""))
        },
        test("a client that cannot be found is not announced") {
          page(conversationRecord, client = None).map(body => assertTrue(!body.contains("\"client\":")))
        },
        test("the languages the form is offered in carry the names configured under Locales") {
          val both =
            Locales(default = "en", locales = Vector(LocaleRecord("en", "English"), LocaleRecord("de", "Deutsch"), LocaleRecord("fr", "Français")))
          val twoLanguages =
            formRecord.copy(localizations = Map("en" -> Map("page_title" -> "Sign In Test"), "de" -> Map("page_title" -> "Anmelden")))
          page(conversationRecord, locales = both, form = twoLanguages).map: body =>
            assertTrue(
              body.contains(""""localeNames":{"en":"English","de":"Deutsch"}""") || body.contains(
                """"localeNames":{"de":"Deutsch","en":"English"}""",
              ),
              !body.contains("Français"),
            )
        },
        test("the consent card is told who is signed in: a name, a masked address and an https picture") {
          val record = consentRecord.copy(
            userEmail = Some(Email("anna@example.com")),
            userClaims = Some(Json.Obj("name" -> Json.Str("Anna Petrova"), "picture" -> Json.Str("https://cdn.example/anna.png"))),
          )
          page(record, formId = "consent").map: body =>
            assertTrue(
              body.contains(""""user":{"name":"Anna Petrova","identifier":"a•••a@example.com","picture":"https://cdn.example/anna.png"}"""),
              !body.contains("anna@example.com"),
            )
        },
        test("an https picture is accepted whatever the case of its scheme") {
          val record = consentRecord.copy(
            userEmail = Some(Email("anna@example.com")),
            userClaims = Some(Json.Obj("picture" -> Json.Str("HTTPS://cdn.example/a.png"))),
          )
          page(record, formId = "consent").map(body => assertTrue(body.contains(""""picture":"HTTPS://cdn.example/a.png"""")))
        },
        test("a user name is cut by code points, so an emoji at the limit is whole") {
          val emoji = "\uD83D\uDE00"
          val record =
            consentRecord.copy(userClaims = Some(Json.Obj("name" -> Json.Str("x" * 199 + emoji + "tail"))), userEmail = Some(Email("a@example.com")))
          page(record, formId = "consent").map(body => assertTrue(body.contains("\"name\":\"" + "x" * 199 + emoji + "\""), !body.contains("tail")))
        },
        test("a picture that is not an https URL is left out, since the browser would load it from wherever it points") {
          val pictures =
            List(
              "http://cdn.example/a.png",
              "javascript:alert(1)",
              "data:image/png;base64,AAAA",
              "//cdn.example/a.png",
              "/a.png",
              "not a url",
              " https://cdn.example/a.png",
              "https://cdn.example/a.png ",
              "https:\\\\cdn.example\\a.png",
              "https://user:pw@cdn.example/a.png",
              "https://@cdn.example/a.png",
              "https://",
              "https:///a.png",
            )
          ZIO.foreach(pictures): picture =>
            val record = consentRecord.copy(
              userEmail = Some(Email("anna@example.com")),
              userClaims = Some(Json.Obj("picture" -> Json.Str(picture))),
            )
            page(record, formId = "consent").map(body => body.contains("\"picture\"")).map(!_)
          .map(results => assertTrue(results.forall(identity)))
        },
        test("a name is built from the given and family names when there is none, and cut to a sane length") {
          val fromParts = consentRecord.copy(
            userClaims = Some(Json.Obj("given_name" -> Json.Str("Anna"), "family_name" -> Json.Str("Petrova"))),
            userPhone = Some(Phone("+77001234567")),
          )
          val long = consentRecord.copy(userClaims = Some(Json.Obj("name" -> Json.Str("x" * 500))), userEmail = Some(Email("a@example.com")))
          for
            first <- page(fromParts, formId = "consent")
            second <- page(long, formId = "consent")
          yield assertTrue(
            first.contains(""""name":"Anna Petrova""""),
            second.contains("\"name\":\"" + "x" * 200 + "\""),
            !second.contains("x" * 201),
          )
        },
        test("with nothing to name the user by, the consent card is told nobody") {
          page(consentRecord, formId = "consent").map(body => assertTrue(!body.contains("\"user\":")))
        },
        test("only a form that is the consent step carries the user") {
          val record = conversationRecord.copy(userEmail = Some(Email("anna@example.com")))
          page(record).map(body => assertTrue(!body.contains("\"user\":")))
        },
      ),
      suite("a theme built from tokens")(
        test("is the base stylesheet, then what its tokens set, then its own CSS") {
          val tokenTheme = theme.copy(css = ".custom { top: 0; }", tokens = Some(ThemeTokens(base = "studio", overrides = None, variables = None)))
          rendered(tokenTheme).map: body =>
            assertTrue(
              body.contains(base),
              body.contains("--brand:#ff6b4a;"),
              body.contains(".custom { top: 0; }"),
              body.indexOf(base) < body.indexOf("--brand:#ff6b4a;"),
              body.indexOf("--brand:#ff6b4a;") < body.indexOf(".custom { top: 0; }"),
              !body.contains(".body { color: red; }"),
            )
        },
        test("needs no CSS of its own") {
          val tokenTheme = theme.copy(
            css = "",
            tokens = Some(ThemeTokens(
              base = "fintech",
              overrides = Some(ThemeOverrides(mode = Some(Mode.dark), brand = None, shape = None, surface = None, background = None)),
              variables = None,
            )),
          )
          rendered(tokenTheme).map(body => assertTrue(body.contains("--brand:#5b5bd6;"), body.contains("color-scheme:dark;")))
        },
        test("applies its overrides over the base") {
          val tokens =
            ThemeTokens(
              base = "studio",
              overrides =
                Some(ThemeOverrides(brand = BrandColor.parse("#112233").toOption, shape = None, surface = None, mode = None, background = None)),
              variables = None,
            )
          rendered(theme.copy(css = "", tokens = Some(tokens))).map: body =>
            assertTrue(body.contains("--brand:#112233;"), !body.contains("--brand:#ff6b4a;"))
        },
        test("wears the material of a ready-made base, with its own CSS after it") {
          val tokens = ThemeTokens(base = "marble", overrides = None, variables = None)
          rendered(theme.copy(css = ".custom { top: 0; }", tokens = Some(tokens))).map: body =>
            assertTrue(
              body.contains("data:image/avif;base64,"),
              body.contains(ThemeCss.material(tokens)),
              body.indexOf("data:image/avif;base64,") < body.indexOf(".custom { top: 0; }"),
              styleBlocksAreBalanced(body),
            )
        },
        test("falls back to the base stylesheet when its base is not one this service knows") {
          rendered(theme.copy(css = "", tokens = Some(ThemeTokens(base = "from-the-future", overrides = None, variables = None)))).map: body =>
            assertTrue(body.contains(base), !body.contains("--brand:#112233;"))
        },
        test("keeps its own CSS on the base stylesheet when its base is not one this service knows") {
          rendered(theme.copy(
            css = ".custom { top: 0; }",
            tokens = Some(ThemeTokens(base = "from-the-future", overrides = None, variables = None)),
          )).map: body =>
            assertTrue(body.contains(base), body.contains(".custom { top: 0; }"), !body.contains("--brand:#112233;"))
        },
        test("has its own CSS escaped like any other, so it cannot end the style element") {
          val tokenTheme =
            theme.copy(css = ".x{}</style><script>alert(1)</script>", tokens = Some(ThemeTokens(base = "studio", overrides = None, variables = None)))
          rendered(tokenTheme).map: body =>
            assertTrue(styleBlocksAreBalanced(body), body.contains("\\3c /style>"))
        },
      ),
      suite("a client's theme overrides")(
        test("come after the theme's own CSS, so they win over it") {
          rendered(fintechTheme, withOverrides).map: body =>
            assertTrue(
              body.contains("--brand:#5b5bd6;"),
              body.contains("--brand:#112233;"),
              body.indexOf(".custom { top: 0; }") < body.indexOf("--brand:#112233;"),
              body.indexOf("--brand:#5b5bd6;") < body.indexOf("--brand:#112233;"),
              // bold is written out, to undo the neutral page of the theme under it
              body.indexOf("--page-light:#ecebe7;") < body.lastIndexOf("--page-light:color-mix(in oklab,var(--brand) 9%"),
            )
        },
        test("go after the CSS of a theme with CSS only") {
          rendered(theme, withOverrides).map: body =>
            assertTrue(
              body.contains(".body { color: red; }"),
              body.indexOf(".body { color: red; }") < body.indexOf("--brand:#112233;"),
            )
        },
        test("go on top of a theme with CSS only, with nothing else changed in it") {
          for
            plain <- rendered(theme)
            over <- rendered(theme, withOverrides)
            // everything up to the end of the theme's own CSS is the page it was, and its CSS is written once
            end = plain.indexOf(".body { color: red; }") + ".body { color: red; }".length
          yield assertTrue(
            end > ".body { color: red; }".length,
            over.take(end) == plain.take(end),
            over.sliding(".body { color: red; }".length).count(_ == ".body { color: red; }") == 1,
            !plain.contains("--brand:#112233;"),
            over.contains("--brand:#112233;"),
          )
        },
        test("write the background they choose after the theme's, the glow included") {
          val flat = clientRecord.copy(themeOverrides = Some(ThemeOverrides(None, None, None, None, Some(Background.flat))))
          val glow = clientRecord.copy(themeOverrides = Some(ThemeOverrides(None, None, None, None, Some(Background.glow))))
          for
            onFlat <- rendered(fintechTheme, flat)
            onGlow <- rendered(fintechTheme, glow)
          yield assertTrue(
            // fintech is built on linear
            onFlat.indexOf("--page-bg:linear-gradient(") < onFlat.indexOf("--page-bg:var(--page);"),
            onGlow.indexOf("--page-bg:linear-gradient(") < onGlow.indexOf("--page-bg:radial-gradient(75% 70% at 50% 40%,var(--glow)"),
          )
        },
        test("change only the shape and the scheme of a ready-made theme") {
          val marble = theme.copy(css = "", tokens = Some(ThemeTokens(base = "marble", overrides = None, variables = None)))
          val sharp = ThemeOverrides(BrandColor.parse("#112233").toOption, Some(Shape.sharp), Some(Surface.soft), None, None)
          for
            plain <- rendered(marble)
            branded <- rendered(marble, clientRecord.copy(themeOverrides = Some(sharp.copy(shape = None))))
            shaped <- rendered(marble, clientRecord.copy(themeOverrides = Some(sharp)))
          yield assertTrue(
            branded == plain,
            shaped.lastIndexOf("--rf:4px;") > shaped.indexOf("data:image/avif"),
            !shaped.contains("--brand:#112233;"),
          )
        },
        test("leave the page exactly as it was when empty or absent") {
          for
            plain <- rendered(fintechTheme)
            none <- rendered(fintechTheme, clientRecord.copy(themeOverrides = None))
            empty <- rendered(
              fintechTheme,
              clientRecord.copy(themeOverrides = Some(ThemeOverrides(brand = None, shape = None, surface = None, mode = None, background = None))),
            )
          yield assertTrue(plain == none, plain == empty, !plain.contains("client overrides"))
        },
      ),
      test("returns 304 if ETag matches") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
          firstResponse <- env.service.renderStep(conversationRecord, None)
          etag = firstResponse.headers.get("ETag").getOrElse("")
          secondResponse <- env.service.renderStep(conversationRecord, Some(etag))
        yield assertTrue(secondResponse.status == Status.NotModified)
      },
      test("uses default theme if client theme is missing") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(None)
          _ <- env.configuration.getTheme.succeedsWith(Some(defaultTheme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
          response <- env.service.renderStep(conversationRecord, None)
          body <- response.body.asString
        yield assertTrue(body.contains(base), body.contains("--brand:#155e75;"))
      },
      test("renders 404 if form not found") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(None)
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
          response <- env.service.renderStep(conversationRecord, None)
          body <- response.body.asString
        yield assertTrue(response.status == Status.NotFound) &&
          assertTrue(body.contains("Page not found")) &&
          assertTrue(
            body.contains(ConversationRenderService.SchemeScript),
            body.indexOf("</style>") < body.indexOf(ConversationRenderService.SchemeScript),
          )
      },
      test("renders Otp step with resend timer") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val sentAt = now.minusSeconds(30)
        val otpStep = ConversationStep.Otp(None, 1, 0, 0, false, 0, Some(sentAt))
        val record = conversationRecord.copy(step = otpStep)
        val otpSettings = OtpSettings(6, 60)

        for
          _ <- TestClock.setTime(now)
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "otp")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getOtpSettings.succeedsWith(otpSettings)
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("\"resendAfter\":30"))
      },
      test("renders a step left with no code sent as pending, and one with a code sent as not") {
        def render(step: ConversationStep.Otp) =
          val env = Env()
          for
            _ <- env.configuration.find.succeedsWith(Some(clientRecord))
            _ <- env.configuration.getTheme.succeedsWith(Some(theme))
            _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "otp")))
            _ <- env.configuration.getLocales.succeedsWith(locales)
            _ <- env.configuration.getTenantLogo.succeedsWith(None)
            _ <- env.configuration.getOtpSettings.succeedsWith(OtpSettings(6, 60))
            response <- env.service.renderStep(conversationRecord.copy(step = step), None)
            body <- response.body.asString
          yield body
        for
          pending <- render(ConversationStep.Otp(None, 0, 0, 0, false, 0, None))
          sent <- render(ConversationStep.Otp(None, 1, 0, 0, false, 0, None))
        yield assertTrue(pending.contains("\"pending\":true"), sent.contains("\"pending\":false"))
      },
      suite("the code step's alternatives")(
        test("the step view carries what the service offers, asked about this conversation") {
          val env = Env()
          val record = conversationRecord.copy(step = sentStep)
          env.codeAlternatives.available.returns(_ => ZIO.succeed(List(CodeAlternative.Passkey)))
          for body <- renderOtp(env, record)
          yield assertTrue(
            body.contains("\"alternatives\":[\"passkey\"]"),
            env.codeAlternatives.available.calls == List(record),
          )
        },
        test("the step view has none when the service offers none") {
          val env = Env()
          for body <- renderOtp(env, conversationRecord.copy(step = sentStep))
          yield assertTrue(body.contains("\"alternatives\":[]"))
        },
        test("they are worked out at each render: a passkey added between two renders is on the second page") {
          val env = Env()
          val record = conversationRecord.copy(step = sentStep)
          for
            before <- renderOtp(env, record)
            _ = env.codeAlternatives.available.returns(_ => ZIO.succeed(List(CodeAlternative.Passkey)))
            after <- renderOtp(env, record)
          yield assertTrue(
            before.contains("\"alternatives\":[]"),
            after.contains("\"alternatives\":[\"passkey\"]"),
            env.codeAlternatives.available.calls.size == 2,
          )
        },
        test("they are offered the same on the page of a fake or a pending step as on a sent one, and the page says nothing else of it") {
          val env = Env()
          env.codeAlternatives.available.returns(_ => ZIO.succeed(List(CodeAlternative.Passkey)))
          for
            fake <- renderOtp(env, conversationRecord.copy(step = sentStep.copy(real = None)))
            real <- renderOtp(env, conversationRecord.copy(step = sentStep.copy(real = Some(ConversationStep.Otp.Real(OtpCode("482913"))))))
            pending <- renderOtp(env, conversationRecord.copy(step = sentStep.copy(real = None, timesRequested = 0)))
          yield assertTrue(
            fake.contains("\"alternatives\":[\"passkey\"]"),
            real.contains("\"alternatives\":[\"passkey\"]"),
            pending.contains("\"alternatives\":[\"passkey\"]"),
            // The code the step holds is never in the page.
            !real.contains("482913"),
          )
        },
        test("a passkey that did not verify is told as the passkey error, and the pending request of the ceremony is never in the page") {
          val env = Env()
          val record = conversationRecord.copy(step = sentStep.copy(passkeyRequest = Some("ceremony-state-48291"), passkeyFailed = true))
          for body <- renderOtp(env, record)
          yield assertTrue(body.contains("\"error\":\"passkey_failed\""), !body.contains("ceremony-state-48291"))
        },
        test("a wrong code is still told as the wrong code") {
          val env = Env()
          val wrong = conversationRecord.copy(step = sentStep.copy(timesSubmitted = 1))
          for body <- renderOtp(env, wrong)
          yield assertTrue(body.contains("\"error\":\"otp_wrong\""))
        },
        test("a step that is not the code step is not asked about") {
          val env = Env()
          val step = ConversationStep.Credential(List(PrimaryCredential.phone), false, false)
          for
            _ <- env.configuration.find.succeedsWith(Some(clientRecord))
            _ <- env.configuration.getTheme.succeedsWith(Some(theme))
            _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
            _ <- env.configuration.getLocales.succeedsWith(locales)
            _ <- env.configuration.getTenantLogo.succeedsWith(None)
            _ <- env.configuration.getPhoneRegions.succeedsWith(List.empty)
            _ <- env.service.renderStep(conversationRecord.copy(step = step), None)
          yield assertTrue(env.codeAlternatives.available.calls.isEmpty)
        },
      ),
      test("renders a masked destination for the OTP recipient") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val otpStep = ConversationStep.Otp(None, 1, 0, 0, false, 0, None)
        val record = conversationRecord.copy(step = otpStep, credential = Some(Left(Email("john@example.com"))))
        val otpSettings = OtpSettings(6, 60)

        for
          _ <- TestClock.setTime(now)
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "otp")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getOtpSettings.succeedsWith(otpSettings)
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("\"destination\":\"j•••n@example.com\""))
      },
      test("omits the destination when no credential is on the conversation") {
        val env = Env()
        val now = Instant.parse("2026-07-13T10:00:00Z")
        val otpStep = ConversationStep.Otp(None, 1, 0, 0, false, 0, None)
        val record = conversationRecord.copy(step = otpStep, credential = None)
        val otpSettings = OtpSettings(6, 60)

        for
          _ <- TestClock.setTime(now)
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "otp")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getOtpSettings.succeedsWith(otpSettings)
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(!body.contains("\"destination\""))
      },
      test("includes all localized scope and claim labels in the consent payload") {
        val env = Env()
        val consentForm = formRecord.copy(
          id = "consent",
          localizations = Map("en" -> Map("page_title" -> "Authorize"), "fr" -> Map("page_title" -> "Autoriser")),
        )

        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(consentForm))
          _ <- env.configuration.getLocales.succeedsWith(consentLocales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getScopes.succeedsWith(Vector(consentScope))
          response <- env.service.renderStep(consentRecord.copy(userEmail = Some(Email("john@example.com"))), None)
          body <- response.body.asString
        yield assertTrue(body.contains("descriptionLocalizations")) &&
          assertTrue(body.contains("Profile")) &&
          assertTrue(body.contains("Profil")) &&
          assertTrue(body.contains("claimLocalizations")) &&
          assertTrue(body.contains("Email address")) &&
          assertTrue(body.contains("Adresse e-mail"))
      },
      test("uses the identity provider logo as consent favicon and brands the consent page with it") {
        val env = Env()
        val consentForm = formRecord.copy(id = "consent")
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(consentForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(Some(TenantLogo("https://acme.test/light.svg", "https://acme.test/dark.svg")))
          _ <- env.configuration.getScopes.succeedsWith(Vector(consentScope))
          response <- env.service.renderStep(consentRecord, None)
          body <- response.body.asString
        yield assertTrue(
          body.contains("""<link rel="icon" href="https://acme.test/light.svg" media="(prefers-color-scheme: light)">"""),
          body.contains(""""logo":{"light":"https://acme.test/light.svg","dark":"https://acme.test/dark.svg"}"""),
        )
      },
      test("puts the openid scope first in the consent payload") {
        val env = Env()
        val consentForm = formRecord.copy(
          id = "consent",
          localizations = Map("en" -> Map("page_title" -> "Authorize")),
        )
        val scopeRecords = Vector(
          ScopeRecord(
            scope = ScopeToken("email"),
            description = Map("en" -> "Email access"),
            claims = Vector.empty,
          ),
          ScopeRecord(
            scope = ScopeToken("openid"),
            description = Map("en" -> "OpenID Connect authentication"),
            claims = Vector.empty,
          ),
          ScopeRecord(
            scope = ScopeToken("offline_access"),
            description = Map("en" -> "Long-term access"),
            claims = Vector.empty,
          ),
        )
        val record = consentRecord.copy(
          step = ConversationStep.Consent(
            Set(ScopeToken("email"), ScopeToken("openid"), ScopeToken("offline_access")),
            allowPartial = false,
          ),
        )

        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(consentForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getScopes.succeedsWith(scopeRecords)
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
          openidIndex = body.indexOf("\"scope\":\"openid\"")
          emailIndex = body.indexOf("\"scope\":\"email\"")
          offlineIndex = body.indexOf("\"scope\":\"offline_access\"")
        yield assertTrue(openidIndex >= 0) &&
          assertTrue(openidIndex < emailIndex) &&
          assertTrue(openidIndex < offlineIndex)
      },
      test("marks a scope the client requires, and openid and offline_access, as not deselectable") {
        val env = Env()
        val consentForm = formRecord.copy(
          id = "consent",
          localizations = Map("en" -> Map("page_title" -> "Authorize")),
        )
        val tokens = List("openid", "offline_access", "phone", "email").map(ScopeToken(_))
        val scopeRecords = tokens.map(token => ScopeRecord(token, Map("en" -> token.toString), Vector.empty)).toVector
        val client = clientRecord.copy(
          consentFlow =
            Some(ConsentFlow(allowPartial = true, rememberDuration = None, requiredScopes = Set(ScopeToken("phone")), offlineAccessOptional = false)),
        )
        val record = consentRecord.copy(step = ConversationStep.Consent(tokens.toSet, allowPartial = true))
        // `deselectable` follows `scope` within each serialized row.
        def deselectable(body: String, scope: String): Boolean =
          s""""scope":"$scope".*?"deselectable":(true|false)""".r.findFirstMatchIn(body).get.group(1).toBoolean

        for
          _ <- env.configuration.find.succeedsWith(Some(client))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(consentForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getScopes.succeedsWith(scopeRecords)
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(
          !deselectable(body, "openid"),
          !deselectable(body, "offline_access"),
          !deselectable(body, "phone"),
          deselectable(body, "email"),
        )
      },
      test("makes offline_access deselectable when the client lets the user turn it off") {
        val env = Env()
        val consentForm = formRecord.copy(
          id = "consent",
          localizations = Map("en" -> Map("page_title" -> "Authorize")),
        )
        val tokens = List("openid", "offline_access").map(ScopeToken(_))
        val scopeRecords = tokens.map(token => ScopeRecord(token, Map("en" -> token.toString), Vector.empty)).toVector
        val client = clientRecord.copy(
          consentFlow = Some(ConsentFlow(allowPartial = true, rememberDuration = None, offlineAccessOptional = true, requiredScopes = Set.empty)),
        )
        val record = consentRecord.copy(step = ConversationStep.Consent(tokens.toSet, allowPartial = true))
        def deselectable(body: String, scope: String): Boolean =
          s""""scope":"$scope".*?"deselectable":(true|false)""".r.findFirstMatchIn(body).get.group(1).toBoolean

        for
          _ <- env.configuration.find.succeedsWith(Some(client))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(consentForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getScopes.succeedsWith(scopeRecords)
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(!deselectable(body, "openid"), deselectable(body, "offline_access"))
      },
      test("includes only claims that are available for the authenticated user") {
        val env = Env()
        val consentForm = formRecord.copy(
          id = "consent",
          localizations = Map("en" -> Map("page_title" -> "Authorize")),
        )
        val scope = consentScope.copy(
          claims = Vector(
            ClaimRecord(Claim("email"), Map("en" -> "Email address")),
            ClaimRecord(Claim("email_verified"), Map("en" -> "Email verification status")),
          ),
        )
        val record = consentRecord.copy(userEmail = Some(Email("john@example.com")))

        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(consentForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getScopes.succeedsWith(Vector(scope))
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("Email address")) &&
          assertTrue(!body.contains("Email verification status"))
      },
      test("treats localized user claims as available and ignores empty values") {
        val env = Env()
        val consentForm = formRecord.copy(
          id = "consent",
          localizations = Map("en" -> Map("page_title" -> "Authorize")),
        )
        val scope = consentScope.copy(
          claims = Vector(
            ClaimRecord(Claim("name"), Map("en" -> "Name")),
            ClaimRecord(Claim("email_verified"), Map("en" -> "Email verification status")),
          ),
        )
        val record = consentRecord.copy(
          userClaims = Some(Json.Obj("name#en" -> Json.Str("John Doe"), "email_verified" -> Json.Null)),
        )

        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(consentForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getScopes.succeedsWith(Vector(scope))
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("Name")) &&
          assertTrue(!body.contains("Email verification status"))
      },
      test("includes array, object, and boolean claim values and flags an invalid grant") {
        val env = Env()
        val consentForm = formRecord.copy(
          id = "consent",
          localizations = Map("en" -> Map("page_title" -> "Authorize")),
        )
        val scope = consentScope.copy(
          claims = Vector(
            ClaimRecord(Claim("arr_claim"), Map("en" -> "Array claim")),
            ClaimRecord(Claim("obj_claim"), Map("en" -> "Object claim")),
            ClaimRecord(Claim("bool_claim"), Map("en" -> "Boolean claim")),
          ),
        )
        val record = consentRecord.copy(
          step = ConversationStep.Consent(Set(ScopeToken("profile")), allowPartial = true, invalidGrant = true),
          userId = Some(UserId(UUID.randomUUID())),
          userPhone = Some(Phone("+12025551234")),
          userClaims = Some(Json.Obj(
            "arr_claim" -> Json.Arr(Chunk(Json.Str("x"))),
            "obj_claim" -> Json.Obj(Chunk("k" -> Json.Str("v"))),
            "bool_claim" -> Json.Bool(true),
          )),
        )

        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(consentForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getScopes.succeedsWith(Vector(scope))
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("\"error\":\"invalid_consent\"")) &&
          assertTrue(body.contains("Array claim")) &&
          assertTrue(body.contains("Object claim")) &&
          assertTrue(body.contains("Boolean claim"))
      },
      test("renders a Password step and surfaces the rate_limit_exceeded error") {
        val env = Env()
        val step = ConversationStep.Password(0, None, 0, true)
        val record = conversationRecord.copy(step = step)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "password")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("versola-step\" content=\"password\"")) &&
          assertTrue(body.contains("\"error\":\"rate_limit_exceeded\""))
      },
      test("renders a Password step and surfaces the temporary_expired error") {
        val env = Env()
        val step = ConversationStep.Password(1, None, 0, false, true)
        val record = conversationRecord.copy(step = step)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "password")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("\"error\":\"temporary_expired\""))
      },
      test("renders a Password step and surfaces the password_wrong error") {
        val env = Env()
        val step = ConversationStep.Password(1, None, 0, false, false)
        val record = conversationRecord.copy(step = step)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "password")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("\"error\":\"password_wrong\""))
      },
      test("renders a SetPassword step and surfaces the rate_limit_exceeded error") {
        val env = Env()
        val step = ConversationStep.SetPassword(0, 0, true, false)
        val record = conversationRecord.copy(step = step)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "set-password")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("versola-step\" content=\"set-password\"")) &&
          assertTrue(body.contains("\"error\":\"rate_limit_exceeded\""))
      },
      test("renders a SetPassword step and surfaces the password_reused error") {
        val env = Env()
        val step = ConversationStep.SetPassword(0, 0, false, true)
        val record = conversationRecord.copy(step = step)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "set-password")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("\"error\":\"password_reused\""))
      },
      test("renders a PasskeyEnroll step and surfaces the enroll_failed error") {
        val env = Env()
        val step = ConversationStep.PasskeyEnroll("req-state", "{}", true)
        val record = conversationRecord.copy(step = step)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "passkey-enroll")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("versola-step\" content=\"passkey-enroll\"")) &&
          assertTrue(body.contains("\"error\":\"enroll_failed\""))
      },
      test("renders an AccessDenied step") {
        val env = Env()
        val record = conversationRecord.copy(step = ConversationStep.AccessDenied)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "access-denied")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(response.status == Status.Ok) &&
          assertTrue(body.contains("versola-step\" content=\"access-denied\""))
      },
      test("surfaces the login_failed error on a Credential step") {
        val env = Env()
        val step = ConversationStep.Credential(List(PrimaryCredential.email), true, false, loginFailed = true)
        val record = conversationRecord.copy(step = step)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("\"error\":\"login_failed\""))
      },
      test("surfaces the passkey_failed error on a Credential step") {
        val env = Env()
        val step = ConversationStep.Credential(List(PrimaryCredential.email), true, false, passkeyFailed = true)
        val record = conversationRecord.copy(step = step)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("\"error\":\"passkey_failed\""))
      },
      test("renders a passkey-only Credential step without the fields it has no use for") {
        val env = Env()
        val step = ConversationStep.Credential(List(PrimaryCredential.phone), false, true, passkeyOnly = true)
        val record = conversationRecord.copy(step = step)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
          regionLookups = env.configuration.getPhoneRegions.times
        yield assertTrue(
          body.contains("\"passkeyOnly\":true"),
          body.contains("\"passkey\":true"),
          !body.contains("phoneRegions"),
          regionLookups == 0,
        )
      },
      test("fetches allowed phone prefixes and skips the password regex for a phone-only Credential step") {
        val env = Env()
        val step = ConversationStep.Credential(List(PrimaryCredential.phone), false, false)
        val record = conversationRecord.copy(step = step)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("\"dialCode\":\"+1\""))
      },
      test("surfaces the otp_wrong error once an OTP has been submitted") {
        val env = Env()
        val otpStep = ConversationStep.Otp(None, 1, 1, 0, false, 0, None)
        val record = conversationRecord.copy(step = otpStep)
        val otpSettings = OtpSettings(6, 60)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "otp")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getOtpSettings.succeedsWith(otpSettings)
          response <- env.service.renderStep(record, None)
          body <- response.body.asString
        yield assertTrue(body.contains("\"error\":\"otp_wrong\""))
      },
    ),
    suite("renderAccount")(
      test("renders the account payload without a logout URL") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "auth-settings")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderAccount(
            clientId,
            StepView.AccountSettings(user = None, sessions = Nil, passkeys = Nil, passkeysEnabled = true, hasPassword = false, passwordRegex = ".*"),
            None,
          )
          body <- response.body.asString
        yield assertTrue(
          !body.contains("\"logoutUrl\""),
        )
      },
      test("names the languages as configured under Locales") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "auth-settings")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderAccount(
            clientId,
            StepView.AccountSettings(user = None, sessions = Nil, passkeys = Nil, passkeysEnabled = true, hasPassword = false, passwordRegex = ".*"),
            None,
          )
          body <- response.body.asString
        yield assertTrue(body.contains(""""localeNames":{"en":"English"}"""))
      },
      test("renders 404 if the auth-settings form is not found") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(None)
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderAccount(
            clientId,
            StepView.AccountSettings(user = None, sessions = Nil, passkeys = Nil, passkeysEnabled = true, hasPassword = false, passwordRegex = ".*"),
            None,
          )
          body <- response.body.asString
        yield assertTrue(response.status == Status.NotFound) &&
          assertTrue(body.contains("Page not found"))
      },
    ),
    suite("renderExpired")(
      test("renders the expired page with an OAuth error return URI") {
        val env = Env()
        val expiredForm = formRecord.copy(
          id = "conversation-expired",
          localizations = Map("en" -> Map("page_title" -> "Conversation expired", "title" -> "Expired")),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(expiredForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(Some(TenantLogo("https://acme.test/light.svg", "https://acme.test/dark.svg")))
          response <- env.service.renderExpired(clientId, redirectUri.encode, Some("test-state"), ResponseMode.Query, None)
          body <- response.body.asString
        yield assertTrue(response.status == Status.Ok) &&
          assertTrue(body.contains("conversation-expired")) &&
          assertTrue(body.contains("error=login_required")) &&
          assertTrue(body.contains("state=test-state")) &&
          assertTrue(body.contains("""<link rel="icon" href="https://acme.test/light.svg" media="(prefers-color-scheme: light)">""")) &&
          assertTrue(body.contains(""""logo":{"light":"https://acme.test/light.svg","dark":"https://acme.test/dark.svg"}""")) &&
          // No client badge is drawn here, so the client is not sent; the language names are.
          assertTrue(!body.contains("\"client\":")) &&
          assertTrue(body.contains(""""localeNames":{"en":"English"}"""))
      },
      test("renders the expired page of a sign-in nothing is known of: no client is looked up and no way back to one is offered") {
        val env = Env()
        val expiredForm = formRecord.copy(
          id = "conversation-expired",
          localizations = Map("en" -> Map("page_title" -> "Conversation expired", "title" -> "Expired")),
        )
        for
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(expiredForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          response <- env.service.renderExpiredUnknown(None)
          body <- response.body.asString
        yield assertTrue(response.status == Status.Ok) &&
          assertTrue(body.contains("conversation-expired")) &&
          assertTrue(!body.contains("login_required")) &&
          assertTrue(!body.contains("redirectUri")) &&
          assertTrue(env.configuration.find.calls.isEmpty, env.configuration.getTenantLogo.calls.isEmpty)
      },
      test("renders the expired page in the locale the user chose, not the tenant default") {
        val env = Env()
        val expiredForm = formRecord.copy(
          id = "conversation-expired",
          localizations = Map(
            "en" -> Map("page_title" -> "Conversation expired"),
            "fr" -> Map("page_title" -> "Conversation expiree"),
          ),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(expiredForm))
          _ <- env.configuration.getLocales.succeedsWith(consentLocales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderExpired(
            clientId,
            redirectUri.encode,
            Some("test-state"),
            ResponseMode.Query,
            Some(List("ru", "fr")),
          )
          body <- response.body.asString
        yield assertTrue(body.contains("<title>Conversation expiree</title>"))
      },
      test("renders the expired page in the tenant default when no requested locale is configured") {
        val env = Env()
        val expiredForm = formRecord.copy(
          id = "conversation-expired",
          localizations = Map(
            "en" -> Map("page_title" -> "Conversation expired"),
            "fr" -> Map("page_title" -> "Conversation expiree"),
          ),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(expiredForm))
          _ <- env.configuration.getLocales.succeedsWith(consentLocales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderExpired(clientId, redirectUri.encode, None, ResponseMode.Query, Some(List("ru")))
          body <- response.body.asString
        yield assertTrue(body.contains("<title>Conversation expired</title>"))
      },
      test("renders the expired page with a signed return URI under a JARM response mode") {
        val env = Env()
        val expiredForm = formRecord.copy(
          id = "conversation-expired",
          localizations = Map("en" -> Map("page_title" -> "Conversation expired", "title" -> "Expired")),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.get.succeedsWith(clientRecord)
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.jwksService.signingKey.succeedsWith(TestEnvConfig.signingKey)
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(expiredForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderExpired(clientId, redirectUri.encode, Some("test-state"), ResponseMode.QueryJwt, None)
          body <- response.body.asString
        yield assertTrue(
          response.status == Status.Ok,
          body.contains("response="),
          !body.contains("error=login_required"),
        )
      },
      test("renders the expired page with a fragment-based OAuth error return URI in fragment mode") {
        val env = Env()
        val expiredForm = formRecord.copy(
          id = "conversation-expired",
          localizations = Map("en" -> Map("page_title" -> "Conversation expired", "title" -> "Expired")),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(expiredForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderExpired(clientId, redirectUri.encode, Some("test-state"), ResponseMode.Fragment, None)
          body <- response.body.asString
        yield assertTrue(response.status == Status.Ok) &&
          assertTrue(body.contains("#error=login_required")) &&
          assertTrue(!body.contains("?error=login_required"))
      },
      test("renders 404 if the conversation-expired form is not found") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(None)
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderExpired(clientId, redirectUri.encode, Some("test-state"), ResponseMode.Query, None)
          body <- response.body.asString
        yield assertTrue(response.status == Status.NotFound) &&
          assertTrue(body.contains("Page not found"))
      },
    ),
    suite("renderLogoutConfirm")(
      test("renders the logout confirmation page") {
        val env = Env()
        val confirmForm = formRecord.copy(
          id = "confirm-logout",
          localizations = Map("en" -> Map("page_title" -> "Sign out?")),
        )
        val mac = MAC(Array.fill(32)(1.toByte))
        val sessionRecord = SessionRecord(
          userId = UserId(UUID.randomUUID()),
          clients = List(ClientEntry(clientId, Instant.EPOCH)),
          userAgentId = testUserAgentId,
          createdAt = Instant.EPOCH,
          amr = Map.empty,
          publicId = PublicSessionId("public-session-1"),
          expiresAt = Instant.EPOCH,
        )
        val session = SessionInfo(mac, sessionRecord)
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(confirmForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderLogoutConfirm(
            session,
            "csrf-token-1",
            Some("https://example.com/post-logout"),
            Some(State("test-state")),
            Some(List("en")),
          )
          body <- response.body.asString
        yield assertTrue(response.status == Status.Ok) &&
          assertTrue(response.header(Header.ContentType).exists(_.mediaType == MediaType.text.html)) &&
          // it holds the token that authorizes the logout
          assertTrue(response.headers.get("Cache-Control").contains("no-cache, no-store")) &&
          assertTrue(body.contains("Sign out?")) &&
          assertTrue(body.contains("csrf-token-1")) &&
          assertTrue(body.contains("https://example.com/post-logout")) &&
          assertTrue(body.contains("test-state")) &&
          assertTrue(body.contains(""""localeNames":{"en":"English"}"""))
      },
      test("renders 404 if the confirm-logout form is not found") {
        val env = Env()
        val mac = MAC(Array.fill(32)(1.toByte))
        val sessionRecord = SessionRecord(
          userId = UserId(UUID.randomUUID()),
          clients = Nil,
          userAgentId = testUserAgentId,
          createdAt = Instant.EPOCH,
          amr = Map.empty,
          publicId = PublicSessionId("public-session-2"),
          expiresAt = Instant.EPOCH,
        )
        val session = SessionInfo(mac, sessionRecord)
        for
          _ <- env.configuration.getTheme.succeedsWith(Some(defaultTheme))
          _ <- env.configuration.getForm.succeedsWith(None)
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderLogoutConfirm(session, "csrf-token-2", None, None, None)
          body <- response.body.asString
        yield assertTrue(response.status == Status.NotFound) &&
          assertTrue(body.contains("Page not found"))
      },
    ),
    suite("renderServiceUnavailable")(
      test("renders the unavailable page with an OAuth error return URI") {
        val env = Env()
        val unavailableForm = formRecord.copy(
          id = "service-unavailable",
          localizations = Map("en" -> Map("page_title" -> "Unavailable", "title" -> "Unavailable")),
        )
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(unavailableForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderServiceUnavailable(clientId, redirectUri.encode, Some("test-state"), ResponseMode.Query, None)
          body <- response.body.asString
        yield assertTrue(response.status == Status.Ok) &&
          assertTrue(body.contains("service-unavailable")) &&
          assertTrue(body.contains("error=temporarily_unavailable")) &&
          assertTrue(body.contains("state=test-state")) &&
          assertTrue(!body.contains("\"client\":")) &&
          assertTrue(body.contains(""""localeNames":{"en":"English"}""")) &&
          assertTrue(body.contains(""""retry":false"""))
      },
      test("a sign-out that cannot be done now is the unavailable page that offers to try again: 503, Retry-After, no client and no way back") {
        val env = Env()
        val unavailableForm = formRecord.copy(
          id = "service-unavailable",
          localizations = Map("en" -> Map("page_title" -> "Unavailable", "title" -> "Unavailable")),
        )
        for
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(unavailableForm))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderLogoutUnavailable(None, retryAfterSeconds = 2)
          body <- response.body.asString
        yield assertTrue(
          response.status == Status.ServiceUnavailable,
          response.headers.get("Retry-After").contains("2"),
          response.headers.get(Header.CacheControl).contains(Header.CacheControl.NoStore),
          body.contains(""""retry":true"""),
          !body.contains("redirectUri"),
          !body.contains("\"client\":"),
          env.configuration.find.calls.isEmpty,
        )
      },
    ),
    suite("renderSubmit")(
      test("redirects to /challenge on RenderStep") {
        val env = Env()
        val step = ConversationStep.Password(0, None, 0, false)
        for
          response <- env.service.renderSubmit(ConversationResult.RenderStep(step), conversationRecord, None)
        yield assertTrue(response.status == Status.SeeOther) &&
          assertTrue(response.header(Header.Location).exists(_.url.path.encode == "/challenge"))
      },
      test("carries the language the form was submitted in to the next step") {
        val env = Env()
        val step = ConversationStep.Password(0, None, 0, false)
        for
          response <- env.service.renderSubmit(ConversationResult.RenderStep(step), conversationRecord, Some("ru"))
        yield assertTrue(response.header(Header.Location).map(_.url.encode).contains("/challenge?ui_locale=ru"))
      },
      // A sign-in that belongs to another cell is sealed and answered by the controller that took the request, which has the cookie the seal is
      // bound to (`ConversationController`); a result that reaches the renderer is one a caller forgot to hand over.
      test("answers a result for another cell that was not handed over as illegal_state, with no redirect and no cookie, whoever holds the address") {
        val env = Env()
        val home = RoutingKey.CellId.parse("kz-2").toOption.get
        for
          handoff <- env.service.renderSubmit(
            ConversationResult.Handoff(
              home,
              ConversationResult.Handoff.Address(credential = Left(Email("user@example.com")), conversation = conversationRecord),
            ),
            conversationRecord,
            None,
          )
          elsewhere <-
            env.service.renderSubmit(ConversationResult.Handoff(home, ConversationResult.Handoff.Submission(None)), conversationRecord, None)
          registration <- env.service.renderSubmit(
            ConversationResult.Handoff(
              home,
              ConversationResult.Handoff.Registration(
                registered = CellHandoff.Registered(
                  credential = Left(Email("user@example.com")),
                  verified = PassedFactorRecord(at = Instant.EPOCH, methods = Set(AuthMethodRef.otp)),
                  tenantId = TenantId("t1"),
                ),
                conversation = conversationRecord,
              ),
            ),
            conversationRecord,
            None,
          )
        yield assertTrue(
          List(handoff, elsewhere, registration).forall(response =>
            response.status == Status.InternalServerError &&
              response.header(Header.Location).isEmpty &&
              response.headers(Header.SetCookie).isEmpty,
          ),
        )
      },
      test("answers the first step of a user held here, and of an address nobody holds that is placed here, alike: a 303 to /challenge") {
        val env = Env()
        for
          signIn <- env.service.renderSubmit(
            ConversationResult.RenderStep(ConversationStep.Password(0, None, 0, false)),
            conversationRecord,
            None,
          )
          unknown <- env.service.renderSubmit(
            ConversationResult.RenderStep(sentStep),
            conversationRecord,
            None,
          )
        yield assertTrue(
          signIn.status == unknown.status,
          signIn.header(Header.Location) == unknown.header(Header.Location),
          signIn.headers(Header.SetCookie).toList == unknown.headers(Header.SetCookie).toList,
        )
      },
      test("redirects to /challenge on BadRequest") {
        val env = Env()
        for
          response <- env.service.renderSubmit(ConversationResult.BadRequest, conversationRecord, None)
        yield assertTrue(response.status == Status.SeeOther) &&
          assertTrue(response.header(Header.Location).exists(_.url.path.encode == "/challenge"))
      },
      test("renders step with error on ServiceUnavailable") {
        val env = Env()
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
          response <- env.service.renderSubmit(ConversationResult.ServiceUnavailable, conversationRecord, None)
          body <- response.body.asString
        yield assertTrue(response.status == Status.Ok) &&
          assertTrue(body.contains("service_unavailable"))
      },
      // The page says "service unavailable" whatever the cause; the log line keeps the code of the place that decided (an alert's text sends the
      // operator to it), and has `service_unavailable` only when nothing more exact was recorded.
      test(
        "a step drawn as unavailable keeps the error code recorded where the outcome was decided, and records service_unavailable when there is none",
      ) {
        val env = Env()
        val rendered = env.service.renderSubmit(ConversationResult.ServiceUnavailable, conversationRecord, None) *>
          logContext.get.map(_.get(Observability.error).map(_.code))
        for
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.configuration.getTheme.succeedsWith(Some(theme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          _ <- env.configuration.getPasswordRegex.succeedsWith(".*")
          _ <- env.configuration.getPhoneRegions.succeedsWith(List(PhoneRegion("US", "+1", 10, "\\d{10}", true)))
          decided <- logContext.locallyWith(identity)(Observability.setError("handoff_unforwarded") *> rendered)
          undecided <- logContext.locallyWith(identity)(rendered)
        yield assertTrue(decided.contains("handoff_unforwarded"), undecided.contains("service_unavailable"))
      },
      test("redirects with code and session cookie on Complete") {
        val env = Env()
        val code = AuthorizationCode(Array.fill(16)(1.toByte))
        val sessionId = SessionId(Array.fill(32)(2.toByte))
        val userId = UserId(UUID.randomUUID())
        val result = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          code,
          sessionId,
          None,
          testUserAgentId,
          UserAgentData(None, userId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.configuration.getSessionTtl.succeedsWith(1.hour)
          _ <- env.configuration.getUserAgentTtl.succeedsWith(180.days)
          response <- env.service.renderSubmit(result, conversationRecord, None)
        yield assertTrue(response.status == Status.SeeOther) &&
          assertTrue(response.header(Header.Location).exists(_.url.encode.contains("code=" + versola.util.Base64Url.encode(code)))) &&
          assertTrue(response.headers.getAll(Header.SetCookie).exists(c =>
            c.value.name == "__Host-SSO_SESSION",
          )) &&
          assertTrue(response.headers.getAll(Header.SetCookie).exists(c =>
            c.value.name == "__Host-SSO_CONVERSATION" && c.value.maxAge.contains(Duration.Zero),
          ))
      },
      test("includes id_token if provided in Complete") {
        val env = Env()
        val code = AuthorizationCode(Array.fill(16)(1.toByte))
        val sessionId = SessionId(Array.fill(32)(2.toByte))
        val userId = UserId(java.util.UUID.randomUUID())
        val idTokenData = ConversationResult.IdTokenData(userId, Map.empty, clientId, PublicSessionId("public-session-1"))
        val result = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          code,
          sessionId,
          Some(idTokenData),
          testUserAgentId,
          UserAgentData(None, userId, UserAgentDetails.parse(None)),
        )

        for
          _ <- env.configuration.getSessionTtl.succeedsWith(1.hour)
          _ <- env.configuration.getUserAgentTtl.succeedsWith(180.days)
          _ <- env.configuration.get.succeedsWith(clientRecord)
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.jwksService.signingKey.succeedsWith(TestEnvConfig.signingKey)
          response <- env.service.renderSubmit(result, conversationRecord, None)
        yield assertTrue(response.header(Header.Location).exists(_.url.encode.contains("id_token=")))
      },
      test("binds the id_token to the state with an s_hash") {
        val env = Env()
        val code = AuthorizationCode(Array.fill(16)(1.toByte))
        val sessionId = SessionId(Array.fill(32)(2.toByte))
        val userId = UserId(java.util.UUID.randomUUID())
        val idTokenData = ConversationResult.IdTokenData(userId, Map.empty, clientId, PublicSessionId("public-session-1"))
        val result = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          code,
          sessionId,
          Some(idTokenData),
          testUserAgentId,
          UserAgentData(None, userId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.configuration.getSessionTtl.succeedsWith(1.hour)
          _ <- env.configuration.getUserAgentTtl.succeedsWith(180.days)
          _ <- env.configuration.get.succeedsWith(clientRecord)
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.jwksService.signingKey.succeedsWith(TestEnvConfig.signingKey)
          response <- env.service.renderSubmit(result, conversationRecord, None)
          location = response.header(Header.Location).map(_.url).get
          idToken = location.queryParams.queryParam("id_token").get
          claims <- JWT.deserialize[Json.Obj](idToken, TestEnvConfig.publicKeys, JWT.Type.JWT)
            .mapError(error => RuntimeException(s"not a verifiable id_token: $error"))
        yield assertTrue(
          claims.get("s_hash") == Some(Json.Str(JWT.leftHalfHash("test-state", TestEnvConfig.signingKey.algorithm))),
          claims.get("c_hash") == Some(Json.Str(JWT.leftHalfHash(Base64Url.encode(code), TestEnvConfig.signingKey.algorithm))),
        )
      },
      test("returns the whole response as a signed JWT when the conversation was started in a JARM mode") {
        val env = Env()
        val code = AuthorizationCode(Array.fill(16)(1.toByte))
        val sessionId = SessionId(Array.fill(32)(2.toByte))
        val userId = UserId(java.util.UUID.randomUUID())
        val result = ConversationResult.Complete(
          redirectUri,
          Some(State("test-state")),
          code,
          sessionId,
          None,
          testUserAgentId,
          UserAgentData(None, userId, UserAgentDetails.parse(None)),
        )
        for
          _ <- env.configuration.getSessionTtl.succeedsWith(1.hour)
          _ <- env.configuration.getUserAgentTtl.succeedsWith(180.days)
          _ <- env.configuration.get.succeedsWith(clientRecord)
          _ <- env.configuration.find.succeedsWith(Some(clientRecord))
          _ <- env.jwksService.signingKey.succeedsWith(TestEnvConfig.signingKey)
          response <- env.service.renderSubmit(
            result,
            conversationRecord.copy(responseMode = ResponseMode.QueryJwt),
            None,
          )
          location = response.header(Header.Location).map(_.url).get
          claims <- JWT.deserialize[Json.Obj](location.queryParams.queryParam("response").get, TestEnvConfig.publicKeys, JWT.Type.JWT)
            .mapError(error => RuntimeException(s"not a verifiable response JWT: $error"))
        yield assertTrue(
          location.queryParams.queryParam("code").isEmpty,
          claims.get("code") == Some(Json.Str(Base64Url.encode(code))),
          claims.get("state") == Some(Json.Str("test-state")),
        )
      },
    ),
    suite("a client's theme overrides on every page that wears a theme")(themedPageTests*),
    suite("renderLogout")(
      test("renders SignedOut view with encoded logout URIs and redirect URI including state") {
        val env = Env()
        val logoutUri1 = URL.decode("https://sp1.example/logout").toOption.get
        val logoutUri2 = URL.decode("https://sp2.example/logout").toOption.get
        for
          _ <- env.configuration.getTheme.succeedsWith(Some(defaultTheme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "signed-out")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderLogout(List(logoutUri1, logoutUri2), Some(redirectUri), Some("st-1"), None, None)
          body <- response.body.asString
        yield assertTrue(response.status == Status.Ok) &&
          assertTrue(response.header(Header.ContentType).exists(_.mediaType == MediaType.text.html)) &&
          assertTrue(response.headers.get("Cache-Control").contains("no-cache, no-store")) &&
          assertTrue(response.headers.get("Referrer-Policy").contains("no-referrer")) &&
          assertTrue(body.contains("versola-step\" content=\"signed-out\"")) &&
          assertTrue(body.contains(logoutUri1.encode)) &&
          assertTrue(body.contains(logoutUri2.encode)) &&
          assertTrue(body.contains(redirectUri.addQueryParam("state", "st-1").encode)) &&
          assertTrue(body.contains(base))
      },
      test("renders the signed-out page in the locale the user chose") {
        val env = Env()
        for
          _ <- env.configuration.getTheme.succeedsWith(Some(defaultTheme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "signed-out")))
          _ <- env.configuration.getLocales.succeedsWith(consentLocales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderLogout(Nil, None, None, Some(List("fr")), None)
          body <- response.body.asString
        yield assertTrue(body.contains("<title>Connexion</title>"))
      },
      test("names the languages as configured under Locales") {
        val env = Env()
        for
          _ <- env.configuration.getTheme.succeedsWith(Some(defaultTheme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "signed-out")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderLogout(Nil, None, None, None, None)
          body <- response.body.asString
        yield assertTrue(body.contains(""""localeNames":{"en":"English"}"""))
      },
      test("omits redirectUri when postLogoutRedirectUri is absent") {
        val env = Env()
        for
          _ <- env.configuration.getTheme.succeedsWith(Some(defaultTheme))
          _ <- env.configuration.getForm.succeedsWith(Some(formRecord.copy(id = "signed-out")))
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderLogout(Nil, None, None, None, None)
          body <- response.body.asString
        yield assertTrue(response.status == Status.Ok) &&
          assertTrue(!body.contains("\"redirectUri\"")) &&
          assertTrue(body.contains("\"logoutUris\":[]"))
      },
      test("renders 404 if signed-out form is not found") {
        val env = Env()
        for
          _ <- env.configuration.getTheme.succeedsWith(Some(defaultTheme))
          _ <- env.configuration.getForm.succeedsWith(None)
          _ <- env.configuration.getLocales.succeedsWith(locales)
          _ <- env.configuration.getTenantLogo.succeedsWith(None)
          response <- env.service.renderLogout(Nil, Some(redirectUri), None, None, None)
          body <- response.body.asString
        yield assertTrue(response.status == Status.NotFound) &&
          assertTrue(body.contains("Page not found"))
      },
    ),
  )
