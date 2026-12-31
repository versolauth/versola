package versola

import versola.util.UnitSpecBase
import zio.http.Routes
import zio.test.*

/** Which listener of `auth` serves what. The main one is what an ingress publishes and what an edge forwards a client or a browser to, so it
  * holds the OAuth and OpenID Connect surface and nothing else. What central and an edge ask of `auth` themselves is on the additional one,
  * which is never published: on the main listener those routes had only their own credentials between them and the outside.
  */
object ListenerRoutesSpec extends UnitSpecBase:

  private def paths(routes: Routes[?, ?]): Set[String] = routes.routes.map(_.routePattern.pathCodec.render).toSet

  /** The first segment of each route a service of the deployment calls. */
  private val service = Set("users", "cell", "antifraud", "service", "settings")

  private def first(path: String): String = path.stripPrefix("/").takeWhile(_ != '/')

  val spec = suite("the listeners of auth")(
    test("the main listener serves no route of central's or of an edge's own calls") {
      val served = paths(PostgresOAuthApp.routes)
      assertTrue(
        served.filter(path => service.contains(first(path))).isEmpty,
        // and it is not empty for another reason: what a client calls is there
        Set("/token", "/par", "/authorize", "/userinfo", "/introspect", "/revoke").subsetOf(served),
      )
    },
    test("the additional listener serves them, and nothing a client or a browser is sent to") {
      val served = PostgresOAuthApp.additionalRoutes.map(paths).getOrElse(Set.empty)
      assertTrue(
        served.map(first) == service,
        Set(
          "/users",
          "/users/arrivals",
          "/users/departures",
          "/cell/handoff",
          "/cell/fingerprints",
          "/cell/tombstones/import",
          "/antifraud/lists/check",
          "/service/configuration/sync",
          "/settings",
        ).subsetOf(served),
      )
    },
    test("the mutual-TLS listener serves none of them either") {
      val served = PostgresOAuthApp.mutualTlsRoutes.map(paths).getOrElse(Set.empty)
      assertTrue(served.nonEmpty, served.filter(path => service.contains(first(path))).isEmpty)
    },
  )
