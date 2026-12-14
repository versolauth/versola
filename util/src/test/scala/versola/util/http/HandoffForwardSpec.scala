package versola.util.http

import zio.json.*
import zio.test.*

object HandoffForwardSpec extends ZIOSpecDefault:

  private val directive = HandoffForward.Directive(
    error = HandoffForward.DirectiveError,
    cell = "kz-2",
    seal = "a.b.c",
    replay = true,
    fallback = Some("https://client.example/cb?error=temporarily_unavailable"),
  )

  def spec = suite("HandoffForward")(
    test("the contract names are the ones the design fixes") {
      assertTrue(
        HandoffForward.Header == "X-Versola-Forward-Handoff",
        HandoffForward.Value == "1",
        HandoffForward.DirectiveError == "handoff",
        HandoffForward.Intake == "/cell/handoff",
        HandoffForward.RefusedHeader == "X-Versola-Handoff-Refused",
        HandoffForward.Deadline.toSeconds == 10L,
        HandoffForward.MaxSealChars == 256 * 1024,
        HandoffForward.MaxEnvelopeBytes == 512 * 1024,
      )
    },
    test("a directive is the JSON object the edge reads, and reads back") {
      val json = directive.toJson
      assertTrue(
        json.fromJson[HandoffForward.Directive] == Right(directive),
        json.contains("\"error\":\"handoff\""),
        json.contains("\"replay\":true"),
      )
    },
    test("a directive with no fallback carries an explicit null, which reads back as none") {
      val plain = directive.copy(fallback = None, replay = false)
      assertTrue(plain.toJson.contains("\"fallback\":null"), plain.toJson.fromJson[HandoffForward.Directive] == Right(plain))
    },
    test("an envelope reads back, and one that lacks the seal is refused") {
      val envelope = HandoffForward.Envelope(seal = "a.b.c", body = Some("Zm9v"), contentType = Some("application/x-www-form-urlencoded"))
      assertTrue(
        envelope.toJson.fromJson[HandoffForward.Envelope] == Right(envelope),
        """{"body":"Zm9v"}""".fromJson[HandoffForward.Envelope].isLeft,
      )
    },
  )
