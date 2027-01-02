package versola.util.theme

import versola.util.ClasspathResource

import java.util.Base64
import scala.util.matching.Regex

/** What a stylesheet can name by `versola:` instead of carrying it, which keeps the CSS an administrator edits short:
  * `@import "versola:base.css";` is the foundation stylesheet, `url("versola:gold-desk-dark.avif")` a picture that ships
  * with Versola. A page is self-contained, so both are written into it when it is rendered.
  */
object ThemeResources:
  private val Materials = Vector("cosmos", "marble", "gold", "sapphire", "silk", "titanium", "emerald")

  /** The pictures a stylesheet may name. */
  val pictures: Vector[String] =
    for
      material <- Materials
      device <- Vector("desk", "phone")
      scheme <- Vector("light", "dark")
    yield s"$material-$device-$scheme.avif"

  // Read once; a build without a file fails loudly rather than serving a half-drawn page.
  private lazy val dataUris: Map[String, String] =
    pictures.map(name =>
      name -> s"data:image/avif;base64,${Base64.getEncoder.encodeToString(ClasspathResource.bytes(s"versola/theme-images/$name"))}",
    ).toMap

  // Only names on the list are looked up, so a stylesheet cannot reach another resource of the classpath.
  private val PictureReference = """url\(\s*(["']?)versola:([a-z0-9.-]+)\1\s*\)""".r

  private val BaseImport = """@import\s+(["'])versola:base\.css\1\s*;""".r

  def hasFoundation(css: String): Boolean = BaseImport.findFirstIn(css).isDefined

  def withoutFoundation(css: String): String = BaseImport.replaceAllIn(css, "")

  /** The stylesheet with what it names written into it; a name that is not known is left as it is.
    *
    * Everything is written once however often it is named, so a short stylesheet cannot grow into a page of any size: the
    * foundation where it is imported first, a picture where it is named or, when it is named again, as a variable.
    */
  def inline(css: String): String =
    val (before, after) = BaseImport.findFirstMatchIn(css) match
      case Some(first) => (s"${first.before}${ThemeCss.baseStylesheet}", withoutFoundation(first.after.toString))
      case None => (css, "")
    val sheet = before + after
    val repeated = PictureReference.findAllMatchIn(sheet).map(_.group(2)).filter(dataUris.contains).toVector
      .groupBy(identity).collect { case (name, uses) if uses.size > 1 => name }.toVector.sorted
    val written = PictureReference.replaceAllIn(
      sheet,
      reference =>
        val name = reference.group(2)
        Regex.quoteReplacement(
          if repeated.contains(name) then s"var(${variable(name)})" else dataUris.get(name).fold(reference.matched)(uri => s"""url("$uri")"""),
        ),
    )
    // At the end: nothing but another @import may stand before an @import of the theme's own.
    if repeated.isEmpty then written
    else s"$written\n:root{${repeated.map(name => s"""${variable(name)}:url("${dataUris(name)}");""").mkString}}"

  private def variable(picture: String): String = s"--versola-${picture.stripSuffix(".avif")}"
