package versola.util.theme

import versola.util.ClasspathResource

import java.util.Base64
import scala.util.matching.Regex

/** What a stylesheet can name by `versola:` instead of carrying it, which keeps the CSS an administrator edits short:
  * `@import "versola:base.css";` is the foundation stylesheet, `url("versola:gold-desk-dark.avif")` a picture that ships
  * with Versola. A page is self-contained, so both are written into it when it is rendered.
  */
object ThemeResources:
  private val Materials = Vector("marble", "gold", "sapphire", "silk", "titanium", "emerald")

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

  /** The stylesheet with what it names written into it; a name that is not known is left as it is. */
  def inline(css: String): String =
    PictureReference.replaceAllIn(
      BaseImport.replaceAllIn(css, _ => Regex.quoteReplacement(ThemeCss.baseStylesheet)),
      reference => Regex.quoteReplacement(dataUris.get(reference.group(2)).fold(reference.matched)(uri => s"""url("$uri")""")),
    )
