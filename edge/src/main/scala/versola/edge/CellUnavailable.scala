package versola.edge

import zio.Duration
import zio.http.*

import java.nio.charset.StandardCharsets

/** What a browser, or a script of a sign-in form, is answered when the cell its request belongs to cannot be reached: the connection was
  * refused, timed out or reset before any answer, or edge's own guard of the calls to that cell turned the call away.
  *
  * It is `503` with `Retry-After`, never a bare `500`, so that a person sees a page and a client knows to come back. Nothing here
  * is read from the request but its `Accept` and `Accept-Language` headers, and nothing of it is echoed, so the page is static.
  * A sign-in form that submitted from script (`submitInline`) writes any answer that is not JSON in the inline shape into the page, which is
  * what the page below is for; a caller that asks for JSON only gets the error as `{"error":"temporarily_unavailable"}`.
  */
object CellUnavailable:

  /** The closed `Observability` code. */
  val Code = "cell_unreachable"

  /** Seconds a client is asked to wait: a restarting cell is back within a few. */
  val RetryAfterSeconds = 5

  private final case class Text(language: String, title: String, description: String)

  private val English =
    Text("en", "Service temporarily unavailable", "The service could not be reached right now. Please try again in a few moments.")
  private val Russian = Text("ru", "Сервис временно недоступен", "Сейчас не удалось связаться с сервисом. Повторите попытку через несколько секунд.")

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

  private def page(text: Text): String =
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
       |@media(prefers-color-scheme:dark){body{background:#141414;color:#f2f2f2}p{color:#aaa}}
       |</style>
       |</head>
       |<body>
       |<main>
       |<h1>${text.title}</h1>
       |<p>${text.description}</p>
       |</main>
       |</body>
       |</html>
       |""".stripMargin

  def response(request: Request): Response =
    val base = Response
      .status(Status.ServiceUnavailable)
      .addHeader(Header.RetryAfter.ByDuration(Duration.fromSeconds(RetryAfterSeconds.toLong)))
      .addHeader(Header.CacheControl.NoStore)
    if wantsJson(request.rawHeader(Header.Accept)) then
      base.copy(body = Body.fromString("""{"error":"temporarily_unavailable"}""")).addHeader(Header.ContentType(MediaType.application.json))
    else
      val text = if languageOf(request.rawHeader(Header.AcceptLanguage)) == "ru" then Russian else English
      base
        .copy(body = Body.fromString(page(text)))
        .addHeader(Header.ContentType(MediaType.text.html, charset = Some(StandardCharsets.UTF_8)))
