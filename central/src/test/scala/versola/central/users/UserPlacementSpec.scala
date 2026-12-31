package versola.central.users

import versola.central.configuration.topology.{CellId, CellRecord, CellState, RegionId}
import zio.test.*

import java.util.UUID

/** Where the directory places a user, in one definition for every answer of central (versolauth/versola#557). */
object UserPlacementSpec extends ZIOSpecDefault:

  private val one = CellId("kz-1")
  private val two = CellId("kz-2")
  private val user = UserId(UUID.fromString("00000000-0000-0000-0000-000000000001"))

  private def cell(id: CellId) =
    CellRecord(
      id = id,
      regionId = RegionId("almaty"),
      internalUrl = "http://auth.internal:9003",
      serviceUrl = "http://auth.internal:9007",
      mtlsUrl = None,
      trustedCertificates = Nil,
      state = CellState.Closed,
      weight = 0,
      publicKeys = Nil,
    )

  def spec = suite("UserPlacement")(
    test("a stored cell is the cell, whatever is configured or registered") {
      assertTrue(
        UserPlacement.cellOf(stored = Some(two), configured = Some(one), registered = Vector(cell(one))).contains(two),
        UserPlacement.cellOf(stored = Some(two), configured = None, registered = Vector.empty).contains(two),
      )
    },
    test("no cell is the configured one when it is registered, whatever its state, and none otherwise") {
      assertTrue(
        UserPlacement.cellOf(stored = None, configured = Some(one), registered = Vector(cell(one), cell(two))).contains(one),
        UserPlacement.cellOf(stored = None, configured = Some(one), registered = Vector(cell(two))).isEmpty,
        UserPlacement.cellOf(stored = None, configured = Some(one), registered = Vector.empty).isEmpty,
        UserPlacement.cellOf(stored = None, configured = None, registered = Vector(cell(one))).isEmpty,
      )
    },
    test("placed changes the cell of the record and nothing else") {
      assertTrue(
        UserPlacement.placed(record = UserDirectoryRecord(user, None), configured = Some(one), registered = Vector(cell(one))) == UserDirectoryRecord(
          user,
          Some(one),
        ),
        UserPlacement.placed(
          record = UserDirectoryRecord(user, Some(two)),
          configured = Some(one),
          registered = Vector(cell(one)),
        ) == UserDirectoryRecord(user, Some(two)),
      )
    },
  )
