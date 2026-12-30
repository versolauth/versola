package versola.util.http

import zio.http.{Response, Status}
import zio.test.*

import java.sql.{SQLException, SQLTransientConnectionException}

object DatabaseUnavailableSpec extends ZIOSpecDefault:
  private def state(code: String) = SQLException("failed", code)

  def spec = suite("DatabaseUnavailable")(
    test("a pool that gave no connection, a lost connection and a database that is shutting down are the database not being reachable") {
      assertTrue(
        DatabaseUnavailable.is(SQLTransientConnectionException("pool - Connection is not available, request timed out after 3000ms")),
        DatabaseUnavailable.is(state("08006")),
        DatabaseUnavailable.is(state("08001")),
        DatabaseUnavailable.is(state("57P01")),
        DatabaseUnavailable.is(state("57P03")),
      )
    },
    test("it is found under what a library wrapped it in") {
      assertTrue(DatabaseUnavailable.is(RuntimeException("query failed", RuntimeException("inner", state("08003")))))
    },
    test("a statement that failed is not: a broken rule, a serialization failure, a cancelled statement, a failure that is not SQL") {
      assertTrue(
        !DatabaseUnavailable.is(state("23505")),
        !DatabaseUnavailable.is(state("40001")),
        !DatabaseUnavailable.is(state("57014")),
        !DatabaseUnavailable.is(SQLException("no state")),
        !DatabaseUnavailable.is(RuntimeException("boom")),
      )
    },
    test("a request that failed for it is answered 503 without Retry-After, and any other failure 500") {
      for
        down <- Observability.errorResponse(RuntimeException("query failed", state("08006")))
        other <- Observability.errorResponse(RuntimeException("boom"))
      yield assertTrue(
        down.status == Status.ServiceUnavailable,
        down.headers.get("Retry-After").isEmpty,
        other.status == Status.InternalServerError,
      )
    },
    test("the answer a client can reach says nothing of the database; the one of an internal endpoint names it, without Retry-After") {
      for
        public <- Observability.errorResponse(RuntimeException("query failed", state("08006")))
        publicBody <- public.body.asString
        internal <- Observability.internalDatabaseUnavailable(RuntimeException("query failed", state("08006")))
        internalBody <- internal.body.asString
      yield assertTrue(
        publicBody.isEmpty,
        internal.status == Status.ServiceUnavailable,
        internalBody == """{"error":"database_unavailable"}""",
        internal.headers.get("Retry-After").isEmpty,
      )
    },
  )
