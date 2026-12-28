package versola.edge

import zio.Duration
import zio.http.*

import java.nio.charset.StandardCharsets

/** What a browser, or a script of a sign-in form, is answered when edge cannot send its request to a cell: the cell it belongs to cannot be
  * reached (the connection was refused, timed out or reset before any answer, or edge's own guard of the calls to that cell turned the call
  * away), no cell takes it (every registered cell is closed, draining, weightless or not usable, [[CellRoutingError]]), or the request is too
  * large to be sent on ([[tooLarge]]).
  *
  * It is `503` with `Retry-After`, never a bare `500` or an empty `503`, so that a person sees a page and a client knows to come back. Nothing here
  * is read from the request but its `Accept` and `Accept-Language` headers, its method and which of the issuer's pages it was for, and nothing
  * of it is echoed: the page is one of a few fixed ones. The `503` page has a link to try again ([[retryTarget]]), because the sign-in the
  * person was in is still there when the cell is back, and a page with nothing to press does not say so.
  * A sign-in form that submitted from script (`submitInline`) writes any answer that is not JSON in the inline shape into the page, which is
  * what the page below is for; a caller that asks for JSON only gets the error as `{"error":"temporarily_unavailable"}`.
  */
object CellUnavailable:

  /** The closed `Observability` code. */
  val Code = "cell_unreachable"

  /** Seconds a client is asked to wait: a restarting cell is back within a few. */
  val RetryAfterSeconds = 5

  private final case class Text(language: String, title: String, description: String, retry: String)

  private val TooLargeCode = "request_too_large"

  private val English =
    Text("en", "Service temporarily unavailable", "The service could not be reached right now. Please try again in a few moments.", "Try again")
  private val Russian =
    Text("ru", "Сервис временно недоступен", "Сейчас не удалось связаться с сервисом. Повторите попытку через несколько секунд.", "Повторить")

  private val TooLargeEnglish =
    Text("en", "The request is too large", "What was sent is more than this service accepts. Please go back and send less.", "")
  private val TooLargeRussian =
    Text("ru", "Запрос слишком большой", "Отправлено больше, чем принимает сервис. Вернитесь назад и отправьте меньше.", "")

  /** The first language of `Accept-Language`, by weight, that the page has; English when none is. */
  private[edge] def languageOf(header: Option[String]): String =
    val ranked = header.toList
      .flatMap(_.split(',').toList)
      .map(_.trim.split(';').toList)
      .flatMap:
        case tag :: parameters =>
          val weight = parameters.map(_.trim).collectFirst { case q if q.startsWith("q=") => q.drop(2).toDoubleOption }.flatten.getOrElse(1.0)
          Some(tag.trim.toLowerCase.takeWhile(_ != '-') -> weight)
        case Nil => None
      .filter((_, weight) => weight > 0)
      .sortBy((_, weight) => -weight)
    ranked.map(_._1).find(Set("en", "ru")).getOrElse("en")

  /** A caller that asked for JSON and for nothing a browser would send (`text/html`, or any type at all). */
  private[edge] def wantsJson(accept: Option[String]): Boolean =
    accept.exists: value =>
      val lower = value.toLowerCase
      lower.contains("application/json") && !lower.contains("text/html") && !lower.contains("*/*")

  /** Where the link of the `503` page leads, one of a closed set and never a part of the request: the page's own address (an empty
    * reference) for a request a browser can simply make again, the current step of the sign-in for a step that was submitted (what was
    * submitted is not sent again, the step is drawn again), the sign-out page for a sign-out that was confirmed. `None`, and no link, for
    * anything else.
    */
  private[edge] def retryTarget(request: Request): Option[String] =
    val first = request.url.path.segments.headOption
    request.method match
      case Method.GET | Method.HEAD => Some("")
      case Method.POST if first.contains("challenge") => Some("/challenge")
      case Method.POST if first.contains("logout") => Some("/logout")
      case _ => None

  private def page(text: Text, retry: Option[String]): String =
    val link = retry.fold("")(target => s"""\n<a href="$target">${text.retry}</a>""")
    s"""<!DOCTYPE html>
       |<html lang="${text.language}">
       |<head>
       |<meta charset="utf-8">
       |<meta name="viewport" content="width=device-width, initial-scale=1">
       |<title>${text.title}</title>
       |<style>
       |body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#fff;color:#1a1a1a}
       |main{max-width:26rem;padding:2rem;text-align:center}
       |h1{font-size:1.4rem;margin:0 0 .75rem}
       |p{margin:0;line-height:1.5;color:#555}
       |a{display:inline-block;margin-top:1.5rem;padding:.6rem 1.4rem;border-radius:12px;background:#1a1a1a;color:#fff;text-decoration:none;font-weight:600}
       |@media(prefers-color-scheme:dark){body{background:#141414;color:#f2f2f2}p{color:#aaa}a{background:#f2f2f2;color:#141414}}
       |</style>
       |</head>
       |<body>
       |<main>
       |<h1>${text.title}</h1>
       |<p>${text.description}</p>$link
       |</main>
       |</body>
       |</html>
       |""".stripMargin

  /** `503`, `Retry-After`, and for a caller that wants JSON only `{"error":"temporarily_unavailable"}`. */
  def response(request: Request): Response =
    answer(request, Status.ServiceUnavailable, English, Russian, """{"error":"temporarily_unavailable"}""", retryTarget(request))
      .addHeader(Header.RetryAfter.ByDuration(Duration.fromSeconds(RetryAfterSeconds.toLong)))

  /** `413`, in the same shapes: a page that says the request is too large, or `{"error":"request_too_large"}`. No `Retry-After`: sending
    * the same request again does not help. */
  def tooLarge(request: Request): Response =
    answer(request, Status.RequestEntityTooLarge, TooLargeEnglish, TooLargeRussian, s"""{"error":"$TooLargeCode"}""", retry = None)

  /** The same two answers for an endpoint a client calls (`/token`, `/par`, ...), which is never given a page whatever it sends in `Accept`:
    * JSON only, `no-store`, and for the first `Retry-After`. */
  def endpointResponse: Response =
    json(Status.ServiceUnavailable, """{"error":"temporarily_unavailable"}""")
      .addHeader(Header.RetryAfter.ByDuration(Duration.fromSeconds(RetryAfterSeconds.toLong)))

  def endpointTooLarge: Response = json(Status.RequestEntityTooLarge, s"""{"error":"$TooLargeCode"}""")

  private def json(status: Status, body: String): Response =
    Response.status(status).addHeader(Header.CacheControl.NoStore).copy(body = Body.fromString(body))
      .addHeader(Header.ContentType(MediaType.application.json))

  private def answer(request: Request, status: Status, english: Text, russian: Text, json: String, retry: Option[String]): Response =
    val base = Response.status(status).addHeader(Header.CacheControl.NoStore)
    if wantsJson(request.rawHeader(Header.Accept)) then
      base.copy(body = Body.fromString(json)).addHeader(Header.ContentType(MediaType.application.json))
    else
      val text = if languageOf(request.rawHeader(Header.AcceptLanguage)) == "ru" then russian else english
      base
        .copy(body = Body.fromString(page(text, retry)))
        .addHeader(Header.ContentType(MediaType.text.html, charset = Some(StandardCharsets.UTF_8)))
