package versola.loadgen.provision

import zio.http.Method
import zio.test.*

/** [[FakeCentral]] answers 400 for a body that leaves out a member central's decoder requires, and
  * for one that names a member a client request does not declare. Both tables are written out by
  * hand, so a member added to a central DTO leaves the fake accepting what central refuses (or
  * refusing what it accepts) and `provision` specs keep passing against a contract that no longer
  * exists. These checks read the DTO declarations and compare.
  */
object FakeCentralTablesSpec extends ZIOSpecDefault:

  private def required(method: Method, path: String): Set[String] =
    FakeCentral.requiredMembers((method, path))

  /** The table's members without the nested ones, which name a DTO of their own. */
  private def topLevel(members: Set[String]): Set[String] = members.filterNot(_.contains('.'))

  private def nested(members: Set[String], prefix: String): Set[String] =
    members.collect { case member if member.startsWith(prefix + ".") => member.stripPrefix(prefix + ".") }

  def spec = suite("FakeCentral member tables")(
    suite("configuration writes")(
      test("a resource create requires what CreateResourceRequest declares mandatory") {
        for expected <- CentralDtoSource.mandatory("CreateResourceRequest")
        yield assertTrue(required(Method.POST, "/configuration/resources") == expected)
      },
      test("a resource update requires what UpdateResourceRequest and its audience patch declare mandatory") {
        for
          expected <- CentralDtoSource.mandatory("UpdateResourceRequest")
          patch <- CentralDtoSource.mandatory("PatchAudience")
          table = required(Method.PUT, "/configuration/resources")
        yield assertTrue(topLevel(table) == expected, nested(table, "audience") == patch)
      },
      test("a permission create and update require what their DTOs declare mandatory") {
        for
          create <- CentralDtoSource.mandatory("CreatePermissionRequest")
          update <- CentralDtoSource.mandatory("UpdatePermissionRequest")
        yield assertTrue(
          required(Method.POST, "/configuration/permissions") == create,
          required(Method.PUT, "/configuration/permissions") == update,
        )
      },
      // `active` is mandatory in the case class and optional on the wire (its codec decodes through
      // a private form that defaults it), so it is the one member the table leaves out on purpose.
      test("a role create and update require what their DTOs declare mandatory") {
        for
          create <- CentralDtoSource.mandatory("CreateRoleRequest")
          update <- CentralDtoSource.mandatory("UpdateRoleRequest")
        yield assertTrue(
          required(Method.POST, "/configuration/roles") == create - "active",
          required(Method.PUT, "/configuration/roles") == update,
        )
      },
    ),
    suite("client registrations")(
      test("each kind's create and update require what its request declares mandatory") {
        for
          createWeb <- CentralDtoSource.mandatory("CreateWebClientRequest")
          createNative <- CentralDtoSource.mandatory("CreateNativeClientRequest")
          createService <- CentralDtoSource.mandatory("CreateServiceClientRequest")
          updateWeb <- CentralDtoSource.mandatory("UpdateWebClientRequest")
          updateNative <- CentralDtoSource.mandatory("UpdateNativeClientRequest")
          updateService <- CentralDtoSource.mandatory("UpdateServiceClientRequest")
        yield assertTrue(
          required(Method.POST, "/configuration/clients/web") == createWeb,
          required(Method.POST, "/configuration/clients/native") == createNative,
          required(Method.POST, "/configuration/clients/service") == createService,
          required(Method.PUT, "/configuration/clients/web") == updateWeb,
          required(Method.PUT, "/configuration/clients/native") == updateNative,
          required(Method.PUT, "/configuration/clients/service") == updateService,
        )
      },
      test("each kind's allowed members are the ones its request declares") {
        for
          createWeb <- CentralDtoSource.all("CreateWebClientRequest")
          createNative <- CentralDtoSource.all("CreateNativeClientRequest")
          createService <- CentralDtoSource.all("CreateServiceClientRequest")
          updateWeb <- CentralDtoSource.all("UpdateWebClientRequest")
          updateNative <- CentralDtoSource.all("UpdateNativeClientRequest")
          updateService <- CentralDtoSource.all("UpdateServiceClientRequest")
          allowed = FakeCentral.allowedMembers
        yield assertTrue(
          allowed((Method.POST, "/configuration/clients/web")) == createWeb,
          allowed((Method.POST, "/configuration/clients/native")) == createNative,
          allowed((Method.POST, "/configuration/clients/service")) == createService,
          allowed((Method.PUT, "/configuration/clients/web")) == updateWeb,
          allowed((Method.PUT, "/configuration/clients/native")) == updateNative,
          allowed((Method.PUT, "/configuration/clients/service")) == updateService,
        )
      },
    ),
    suite("internal consistency")(
      test("every required member of a client request is one the request is allowed to carry") {
        val unallowed = for
          ((method, path), members) <- FakeCentral.requiredMembers.toList
          allowed <- FakeCentral.allowedMembers.get((method, path)).toList
          missing = members -- allowed
          if missing.nonEmpty
        yield (method, path, missing)
        assertTrue(unallowed.isEmpty)
      },
    ),
  )
