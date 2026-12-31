package versola.util.theme

import zio.json.JsonCodec
import zio.schema.{Schema, derived}

import java.nio.charset.StandardCharsets
import java.util.Base64

/** A built-in starting point for a theme.
  *
  * A `material` one (gold, marble, silk...) is a finished look: a stylesheet and pictures of its own, which fix the
  * colours, the page and the buttons. A theme built on it can change only the shape and the colour scheme.
  */
case class ThemePreset(
    id: String,
    title: Map[String, String],
    tokens: ResolvedTokens,
    material: Boolean,
) derives JsonCodec, Schema

/** The themes that ship with Versola, a theme's possible bases. They are code, not rows: they cannot be edited
  * or deleted, and a change here reaches every theme built on one.
  */
object ThemePresets:
  val DefaultId = "versola"

  // The colours are literals; a test pins the list, so one that does not parse cannot drop a preset unnoticed.
  private def preset(id: String, en: String, ru: String, brand: String, shape: Shape, surface: Surface, background: Background): Option[ThemePreset] =
    BrandColor.parse(brand).toOption.map: colour =>
      ThemePreset(id, Map("en" -> en, "ru" -> ru), ResolvedTokens(colour, shape, surface, Mode.auto, background), material = false)

  // The accent and the shape are the ones the material's stylesheet is drawn with; its page comes from its pictures.
  private def material(id: String, en: String, ru: String, brand: String, shape: Shape): Option[ThemePreset] =
    preset(id, en, ru, brand, shape, Surface.neutral, Background.flat).map(_.copy(material = true))

  val all: Vector[ThemePreset] = Vector(
    preset(DefaultId, "Versola", "Versola", "#155e75", Shape.soft, Surface.bold, Background.glow),
    preset("studio", "Studio", "Студия", "#ff6b4a", Shape.round, Surface.bold, Background.glow),
    preset("fintech", "Fintech", "Финтех", "#5b5bd6", Shape.soft, Surface.neutral, Background.linear),
    preset("wellness", "Wellness", "Велнес", "#0e9f8e", Shape.round, Surface.soft, Background.horizon),
    preset("editorial", "Editorial", "Редакционный", "#14130f", Shape.sharp, Surface.neutral, Background.flat),
    preset("sunny", "Sunny", "Солнечный", "#f5c518", Shape.soft, Surface.bold, Background.glow),
    preset("berry", "Berry", "Ягодный", "#b4348a", Shape.round, Surface.bold, Background.glow),
    material("marble", "Marble", "Мрамор", "#2b2b2c", Shape.round),
    material("gold", "Gold", "Золото", "#d8b56b", Shape.round),
    material("sapphire", "Sapphire", "Сапфир", "#1f4fa8", Shape.soft),
    material("silk", "Silk", "Шелк", "#8f2f4b", Shape.soft),
    material("titanium", "Titanium", "Титан", "#2f6fd6", Shape.soft),
    material("emerald", "Emerald", "Изумруд", "#0b5a43", Shape.soft),
  ).flatten

  private val Picture = """url\("(img/[a-z-]+\.avif)"\)""".r

  // A page is self-contained, so the pictures are written into the stylesheet. Read once; a build without a file fails
  // loudly rather than serving a half-drawn page.
  private lazy val materials: Map[String, String] =
    all.filter(_.material).map(preset => preset.id -> inlined(preset.id)).toMap

  private def inlined(id: String): String =
    Picture.replaceAllIn(
      String(resource(s"$id.css"), StandardCharsets.UTF_8),
      picture => s"""url("data:image/avif;base64,${Base64.getEncoder.encodeToString(resource(picture.group(1)))}")""",
    )

  private def resource(name: String): Array[Byte] =
    val path = s"versola/themes/$name"
    val stream = Option(getClass.getClassLoader.getResourceAsStream(path)).getOrElse:
      throw IllegalStateException(s"Classpath resource $path is missing")
    try stream.readAllBytes()
    finally stream.close()

  /** The stylesheet of a material theme with its pictures inside; empty for any other. */
  def stylesheet(id: String): String = materials.getOrElse(id, "")

  /** The overrides that apply on a base. A material keeps its own colours and page: a brand colour or a tinted page laid
    * over it would clash with its pictures, so only the shape and the colour scheme are taken.
    */
  def applicable(base: String, overrides: ThemeOverrides): ThemeOverrides =
    if find(base).exists(_.material) then overrides.copy(brand = None, surface = None, background = None) else overrides

  def find(id: String): Option[ThemePreset] = all.find(_.id == id)

  /** The tokens with the base's values under the overrides; fails when the base is not a preset. */
  def resolve(tokens: ThemeTokens): Either[String, ResolvedTokens] =
    find(tokens.base)
      .toRight(s"The base is not a built-in theme (${all.map(_.id).mkString(", ")})")
      .map: base =>
        val overrides = applicable(tokens.base, tokens.overrides.getOrElse(ThemeOverrides.empty))
        ResolvedTokens(
          brand = overrides.brand.getOrElse(base.tokens.brand),
          shape = overrides.shape.getOrElse(base.tokens.shape),
          surface = overrides.surface.getOrElse(base.tokens.surface),
          mode = overrides.mode.getOrElse(base.tokens.mode),
          background = overrides.background.getOrElse(base.tokens.background),
        )
