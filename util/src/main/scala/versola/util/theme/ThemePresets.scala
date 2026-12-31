package versola.util.theme

import zio.json.JsonCodec
import zio.schema.{Schema, derived}

/** A built-in starting point for a theme. */
case class ThemePreset(
    id: String,
    title: Map[String, String],
    tokens: ResolvedTokens,
) derives JsonCodec, Schema

/** The themes that ship with Versola, a theme's possible bases. They are code, not rows: they cannot be edited
  * or deleted, and a change here reaches every theme built on one.
  */
object ThemePresets:
  val DefaultId = "versola"

  // The colours are literals; a test pins the list, so one that does not parse cannot drop a preset unnoticed.
  private def preset(id: String, en: String, ru: String, brand: String, shape: Shape, surface: Surface, background: Background): Option[ThemePreset] =
    BrandColor.parse(brand).toOption.map: colour =>
      ThemePreset(id, Map("en" -> en, "ru" -> ru), ResolvedTokens(colour, shape, surface, Mode.auto, background))

  // The ids are stored in themes and stay; a title or a colour may change.
  val all: Vector[ThemePreset] = Vector(
    preset(DefaultId, "Versola", "Versola", "#155e75", Shape.soft, Surface.bold, Background.glow),
    preset("studio", "Terracotta", "Терракота", "#9a4a34", Shape.soft, Surface.bold, Background.glow),
    preset("fintech", "Indigo", "Индиго", "#2c4a94", Shape.soft, Surface.neutral, Background.linear),
    preset("wellness", "Pine", "Хвоя", "#2d6555", Shape.round, Surface.soft, Background.horizon),
    preset("editorial", "Ink", "Чернила", "#1b1a17", Shape.sharp, Surface.neutral, Background.flat),
    preset("sunny", "Bronze", "Бронза", "#85602a", Shape.soft, Surface.bold, Background.glow),
    preset("berry", "Plum", "Слива", "#6d2f52", Shape.round, Surface.bold, Background.glow),
  ).flatten

  /** What a page looks like when its theme or the theme's base is not known. */
  val default: Option[ResolvedTokens] = all.find(_.id == DefaultId).map(_.tokens)

  def find(id: String): Option[ThemePreset] = all.find(_.id == id)

  /** The tokens with the base's values under the overrides; fails when the base is not a preset. */
  def resolve(tokens: ThemeTokens): Either[String, ResolvedTokens] =
    find(tokens.base)
      .toRight(s"The base is not a built-in theme (${all.map(_.id).mkString(", ")})")
      .map: base =>
        val overrides = tokens.overrides.getOrElse(ThemeOverrides.empty)
        ResolvedTokens(
          brand = overrides.brand.getOrElse(base.tokens.brand),
          shape = overrides.shape.getOrElse(base.tokens.shape),
          surface = overrides.surface.getOrElse(base.tokens.surface),
          mode = overrides.mode.getOrElse(base.tokens.mode),
          background = overrides.background.getOrElse(base.tokens.background),
        )
