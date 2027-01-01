package versola.edge

import versola.edge.model.*
import versola.util.{ReloadingCache, Secret}
import zio.*
import zio.http.URL
import zio.test.*

import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateKey

object PermissionServiceSpec extends ZIOSpecDefault:

  private lazy val edgeConfig =
    val gen = KeyPairGenerator.getInstance("RSA").nn
    gen.initialize(2048)
    EdgeConfig(
      id = EdgeId("edge-1"),
      keyId = "kid-1",
      privateKey = gen.generateKeyPair().nn.getPrivate.asInstanceOf[RSAPrivateKey],
      security = EdgeConfig.Security(
        tokenEncryption = EdgeConfig.Security.TokenEncryption(Secret.Bytes32(Array.fill(32)(3.toByte))),
        edgeSessions = EdgeConfig.Security.EdgeSessions(Secret.Bytes32(Array.fill(32)(5.toByte)), 1.hour),
      ),
      central = EdgeConfig.CentralConfig(url = URL.decode("https://central.example").toOption.get),
      versolaUrl = URL.decode("https://idp.example").toOption.get,
      edgeUrl = URL.decode("https://edge.example").toOption.get,
      configurationCacheRefreshInterval = 5.minutes,
    )

  private val readPerm = PermissionId("read")
  private val writePerm = PermissionId("write")
  private val adminPerm = PermissionId("admin")

  private val listUsersEndpoint = ResourceEndpointId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-000000000001"))
  private val createUserEndpoint = ResourceEndpointId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-000000000002"))
  private val deleteUserEndpoint = ResourceEndpointId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-000000000003"))

  private val viewerRole = RoleId("viewer")
  private val editorRole = RoleId("editor")
  private val adminRole = RoleId("admin")

  private val serviceClient = ClientId("svc-1")
  private val unknownClient = ClientId("svc-missing")

  private val defaultTenant = TenantId.default

  private val rolesMap: Map[(TenantId, RoleId), Set[PermissionId]] = Map(
    (defaultTenant, viewerRole) -> Set(readPerm),
    (defaultTenant, editorRole) -> Set(readPerm, writePerm),
    (defaultTenant, adminRole) -> Set(readPerm, writePerm, adminPerm),
  )

  private val permissionsMap: Map[(TenantId, PermissionId), Set[ResourceEndpointId]] = Map(
    (defaultTenant, readPerm) -> Set(listUsersEndpoint),
    (defaultTenant, writePerm) -> Set(createUserEndpoint),
    (defaultTenant, adminPerm) -> Set(deleteUserEndpoint),
  )

  private def rolesClient(value: Map[(TenantId, RoleId), Set[PermissionId]]): RolesSyncClient =
    new RolesSyncClient:
      override def getAll: Task[Map[(TenantId, RoleId), Set[PermissionId]]] = ZIO.succeed(value)

  private def permissionsClient(value: Map[(TenantId, PermissionId), Set[ResourceEndpointId]]): PermissionsSyncClient =
    new PermissionsSyncClient:
      override def getAll: Task[Map[(TenantId, PermissionId), Set[ResourceEndpointId]]] = ZIO.succeed(value)

  private def permissionsOf(clients: Map[ClientId, OAuthClient]): Map[ClientId, Set[PermissionId]] =
    clients.view.mapValues(_.permissions).toMap

  private def clientsClient(value: Map[ClientId, OAuthClient]): ClientPermissionsSyncClient =
    new ClientPermissionsSyncClient:
      override def getAll: Task[Map[ClientId, Set[PermissionId]]] = ZIO.succeed(permissionsOf(value))

  private def buildService(
      roles: Map[(TenantId, RoleId), Set[PermissionId]] = rolesMap,
      permissions: Map[(TenantId, PermissionId), Set[ResourceEndpointId]] = permissionsMap,
      clients: Map[ClientId, OAuthClient] = Map.empty,
      rolesFromCentral: Map[(TenantId, RoleId), Set[PermissionId]] = Map.empty,
      permissionsFromCentral: Map[(TenantId, PermissionId), Set[ResourceEndpointId]] = Map.empty,
      clientsFromCentral: Map[ClientId, OAuthClient] = Map.empty,
  ): PermissionService =
    val rolesCache = ReloadingCache(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(roles)))
    val permissionsCache = ReloadingCache(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(permissions)))
    val clientsCache = ReloadingCache(Unsafe.unsafe(unsafe ?=> Ref.unsafe.make(permissionsOf(clients))))
    PermissionService.Impl(
      rolesCache,
      permissionsCache,
      clientsCache,
      rolesClient(rolesFromCentral),
      permissionsClient(permissionsFromCentral),
      clientsClient(clientsFromCentral),
    )

  def spec = suite("PermissionService")(
    suite("getAllowedEndpointsForRoles")(
      test("returns endpoints composed from a single role's permissions") {
        val service = buildService()
        for endpoints <- service.getAllowedEndpointsForRoles(defaultTenant, List(viewerRole))
        yield assertTrue(endpoints == Set(listUsersEndpoint))
      },
      test("merges and dedupes endpoints across multiple roles") {
        val service = buildService()
        for endpoints <- service.getAllowedEndpointsForRoles(defaultTenant, List(viewerRole, editorRole))
        yield assertTrue(endpoints == Set(listUsersEndpoint, createUserEndpoint))
      },
      test("returns empty set when role list is empty") {
        val service = buildService()
        for endpoints <- service.getAllowedEndpointsForRoles(defaultTenant, Nil)
        yield assertTrue(endpoints.isEmpty)
      },
      test("ignores unknown roles silently") {
        val service = buildService()
        for endpoints <- service.getAllowedEndpointsForRoles(defaultTenant, List(RoleId("ghost"), viewerRole))
        yield assertTrue(endpoints == Set(listUsersEndpoint))
      },
      test("returns empty set when role grants permissions absent from permissionsCache") {
        val service = buildService(permissions = Map.empty)
        for endpoints <- service.getAllowedEndpointsForRoles(defaultTenant, List(adminRole))
        yield assertTrue(endpoints.isEmpty)
      },
      test("returns full endpoint set for admin role") {
        val service = buildService()
        for endpoints <- service.getAllowedEndpointsForRoles(defaultTenant, List(adminRole))
        yield assertTrue(endpoints == Set(listUsersEndpoint, createUserEndpoint, deleteUserEndpoint))
      },
      test("does not leak permissions granted to the same role in a different tenant") {
        val tenantA = TenantId("tenant-a")
        val multiTenantRoles: Map[(TenantId, RoleId), Set[PermissionId]] = Map(
          (defaultTenant, viewerRole) -> Set(readPerm),
          (tenantA, editorRole) -> Set(writePerm),
        )
        val service = buildService(roles = multiTenantRoles)
        for endpoints <- service.getAllowedEndpointsForRoles(defaultTenant, List(editorRole))
        yield assertTrue(endpoints.isEmpty)
      },
    ),
    suite("a permission id that two tenants hold")(
      // The same id in two tenants is two permissions: what one tenant's opens says nothing about the other's, in either direction.
      test("a role is given the endpoints of its own tenant's permission, not those the other tenant's opens") {
        val tenantA = TenantId("tenant-a")
        val service = buildService(
          roles = Map((defaultTenant, viewerRole) -> Set(readPerm), (tenantA, viewerRole) -> Set(readPerm)),
          permissions = Map(
            (defaultTenant, readPerm) -> Set(listUsersEndpoint),
            (tenantA, readPerm) -> Set(listUsersEndpoint, deleteUserEndpoint),
          ),
        )
        for
          own <- service.getAllowedEndpointsForRoles(defaultTenant, List(viewerRole))
          other <- service.getAllowedEndpointsForRoles(tenantA, List(viewerRole))
        yield assertTrue(own == Set(listUsersEndpoint), other == Set(listUsersEndpoint, deleteUserEndpoint))
      },
      test("a role is given nothing by a permission only another tenant holds") {
        val tenantA = TenantId("tenant-a")
        val service = buildService(
          roles = Map((defaultTenant, viewerRole) -> Set(readPerm)),
          permissions = Map((tenantA, readPerm) -> Set(listUsersEndpoint)),
        )
        for endpoints <- service.getAllowedEndpointsForRoles(defaultTenant, List(viewerRole))
        yield assertTrue(endpoints.isEmpty)
      },
      test("a client is given the endpoints of the permission of the tenant of its token") {
        val tenantA = TenantId("tenant-a")
        val client = OAuthClient(
          id = serviceClient,
          credential = ClientCredential.ClientSecret(Secret(Array.fill(8)(1.toByte))),
          permissions = Set(writePerm),
          accessTokenTtl = 15.minutes,
          requireSignedRequestObject = false,
          requirePushedAuthorizationRequests = false,
          applicationType = ApplicationType.web,
          redirectUris = Set.empty,
        )
        val service = buildService(
          clients = Map(serviceClient -> client),
          permissions = Map(
            (defaultTenant, writePerm) -> Set(createUserEndpoint),
            (tenantA, writePerm) -> Set(createUserEndpoint, deleteUserEndpoint),
          ),
        )
        for
          own <- service.getAllowedEndpointsForClient(defaultTenant, serviceClient)
          elsewhere <- service.getAllowedEndpointsForClient(TenantId("tenant-b"), serviceClient)
        yield assertTrue(own == Set(createUserEndpoint), elsewhere.isEmpty)
      },
      test("the permissions a role holds for an endpoint are judged by its own tenant's copies") {
        val tenantA = TenantId("tenant-a")
        val service = buildService(
          roles = Map((defaultTenant, viewerRole) -> Set(readPerm)),
          permissions = Map(
            (defaultTenant, readPerm) -> Set(listUsersEndpoint),
            (tenantA, readPerm) -> Set(deleteUserEndpoint),
          ),
        )
        for permissions <- service.getPermissionsForRoles(defaultTenant, List(viewerRole), Set(deleteUserEndpoint))
        yield assertTrue(permissions.isEmpty)
      },
    ),
    suite("getAllowedEndpointsForClient")(
      test("returns endpoints composed from the client's permissions") {
        val client =
          OAuthClient(
            id = serviceClient,
            credential = ClientCredential.ClientSecret(Secret(Array.fill(8)(1.toByte))),
            permissions = Set(writePerm),
            accessTokenTtl = 15.minutes,
            requireSignedRequestObject = false,
            requirePushedAuthorizationRequests = false,
            applicationType = ApplicationType.web,
            redirectUris = Set.empty,
          )
        val service = buildService(clients = Map(serviceClient -> client))
        for endpoints <- service.getAllowedEndpointsForClient(defaultTenant, serviceClient)
        yield assertTrue(endpoints == Set(createUserEndpoint))
      },
      test("returns empty set when client is missing from the cache") {
        val service = buildService()
        for endpoints <- service.getAllowedEndpointsForClient(defaultTenant, unknownClient)
        yield assertTrue(endpoints.isEmpty)
      },
      test("returns empty set when client has no permissions") {
        val client = OAuthClient(
          id = serviceClient,
          credential = ClientCredential.ClientSecret(Secret(Array.fill(8)(1.toByte))),
          permissions = Set.empty,
          accessTokenTtl = 15.minutes,
          requireSignedRequestObject = false,
          requirePushedAuthorizationRequests = false,
          applicationType = ApplicationType.web,
          redirectUris = Set.empty,
        )
        val service = buildService(clients = Map(serviceClient -> client))
        for endpoints <- service.getAllowedEndpointsForClient(defaultTenant, serviceClient)
        yield assertTrue(endpoints.isEmpty)
      },
      test("ignores client permissions that map to no endpoints") {
        val client = OAuthClient(
          id = serviceClient,
          credential = ClientCredential.ClientSecret(Secret(Array.fill(8)(1.toByte))),
          permissions = Set(PermissionId("unmapped")),
          accessTokenTtl = 15.minutes,
          requireSignedRequestObject = false,
          requirePushedAuthorizationRequests = false,
          applicationType = ApplicationType.web,
          redirectUris = Set.empty,
        )
        val service = buildService(clients = Map(serviceClient -> client))
        for endpoints <- service.getAllowedEndpointsForClient(defaultTenant, serviceClient)
        yield assertTrue(endpoints.isEmpty)
      },
    ),
    suite("getPermissionsForRoles")(
      test("returns permissions whose endpoint IDs intersect with the provided set") {
        val service = buildService()
        for permissions <- service.getPermissionsForRoles(
            defaultTenant,
            List(adminRole),
            Set(listUsersEndpoint),
          )
        yield assertTrue(permissions == Set(readPerm))
      },
      test("returns multiple permissions when several intersect") {
        val service = buildService()
        for permissions <- service.getPermissionsForRoles(
            defaultTenant,
            List(adminRole),
            Set(listUsersEndpoint, createUserEndpoint),
          )
        yield assertTrue(permissions == Set(readPerm, writePerm))
      },
      test("returns empty set when no permission endpoint IDs intersect") {
        val service = buildService()
        val unrelatedEndpoint = ResourceEndpointId(java.util.UUID.fromString("018f0f2a-1c7b-7000-8000-000000000099"))
        for permissions <- service.getPermissionsForRoles(
            defaultTenant,
            List(adminRole),
            Set(unrelatedEndpoint),
          )
        yield assertTrue(permissions.isEmpty)
      },
      test("returns empty set when role list is empty") {
        val service = buildService()
        for permissions <- service.getPermissionsForRoles(defaultTenant, Nil, Set(listUsersEndpoint))
        yield assertTrue(permissions.isEmpty)
      },
      test("returns empty set when endpointIds is empty") {
        val service = buildService()
        for permissions <- service.getPermissionsForRoles(
            defaultTenant,
            List(adminRole),
            Set.empty,
          )
        yield assertTrue(permissions.isEmpty)
      },
      test("does not leak permissions granted to the same role in a different tenant") {
        val tenantA = TenantId("tenant-a")
        val multiTenantRoles: Map[(TenantId, RoleId), Set[PermissionId]] = Map(
          (defaultTenant, viewerRole) -> Set(readPerm),
          (tenantA, editorRole) -> Set(writePerm),
        )
        val service = buildService(roles = multiTenantRoles)
        for permissions <- service.getPermissionsForRoles(
            defaultTenant,
            List(viewerRole, editorRole),
            Set(listUsersEndpoint, createUserEndpoint),
          )
        yield assertTrue(permissions == Set(readPerm))
      },
    ),
    test("refreshNow replaces every cache with what central serves") {
      val client =
        OAuthClient(
          id = serviceClient,
          credential = ClientCredential.ClientSecret(Secret(Array.fill(8)(1.toByte))),
          permissions = Set(writePerm),
          accessTokenTtl = 15.minutes,
          requireSignedRequestObject = false,
          requirePushedAuthorizationRequests = false,
          applicationType = ApplicationType.web,
          redirectUris = Set.empty,
        )
      val service = buildService(
        roles = Map.empty,
        permissions = Map.empty,
        rolesFromCentral = rolesMap,
        permissionsFromCentral = permissionsMap,
        clientsFromCentral = Map(serviceClient -> client),
      )
      for
        beforeRoles <- service.getAllowedEndpointsForRoles(defaultTenant, List(editorRole))
        beforeClient <- service.getAllowedEndpointsForClient(defaultTenant, serviceClient)
        _ <- service.refreshNow
        afterRoles <- service.getAllowedEndpointsForRoles(defaultTenant, List(editorRole))
        afterClient <- service.getAllowedEndpointsForClient(defaultTenant, serviceClient)
      yield assertTrue(
        beforeRoles.isEmpty,
        beforeClient.isEmpty,
        afterRoles == Set(listUsersEndpoint, createUserEndpoint),
        afterClient == Set(createUserEndpoint),
      )
    },
    suite("live")(
      test("wires the three sync clients into caches the service reads from") {
        ZIO.scoped:
          for
            service <- ZIO.service[PermissionService].provideSome[Scope](
              ZLayer.succeed(rolesClient(rolesMap)),
              ZLayer.succeed(permissionsClient(permissionsMap)),
              ZLayer.succeed(clientsClient(Map.empty)),
              ZLayer.succeed(edgeConfig),
              PermissionService.live,
            )
            permissions <- service.getPermissionsForRoles(
              defaultTenant,
              List(editorRole),
              Set(listUsersEndpoint, createUserEndpoint),
            )
          yield assertTrue(permissions == Set(readPerm, writePerm))
      },
    ),
  ) @@ TestAspect.silentLogging
end PermissionServiceSpec
