package versola.util.theme

import zio.json.*
import zio.test.*

import scala.math.{cbrt, max, min, pow}

object ThemeBackgroundSpec extends ZIOSpecDefault:
  private type Rgb = (Double, Double, Double)

  private def rgb(hex: String): Rgb =
    def part(from: Int) = Integer.parseInt(hex.substring(from, from + 2), 16).toDouble
    (part(1), part(3), part(5))

  private def toLinear(value: Double): Double =
    val unit = value / 255.0
    if unit <= 0.04045 then unit / 12.92 else pow((unit + 0.055) / 1.055, 2.4)

  private def fromLinear(value: Double): Double =
    val clamped = max(0.0, min(1.0, value))
    255.0 * (if clamped <= 0.0031308 then clamped * 12.92 else 1.055 * pow(clamped, 1 / 2.4) - 0.055)

  private def toOklab(colour: Rgb): (Double, Double, Double) =
    val (r, g, b) = (toLinear(colour._1), toLinear(colour._2), toLinear(colour._3))
    val l = cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b)
    val m = cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b)
    val s = cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b)
    (
      0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s,
      1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s,
      0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s,
    )

  private def fromOklab(lab: (Double, Double, Double)): Rgb =
    val (lightness, a, b) = lab
    val l = pow(lightness + 0.3963377774 * a + 0.2158037573 * b, 3)
    val m = pow(lightness - 0.1055613458 * a - 0.0638541728 * b, 3)
    val s = pow(lightness - 0.0894841775 * a - 1.2914855480 * b, 3)
    (
      fromLinear(4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s),
      fromLinear(-1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s),
      fromLinear(-0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s),
    )

  // `color-mix(in oklab, first share%, second)`.
  private def mix(first: Rgb, share: Double, second: Rgb): Rgb =
    val (x, y) = (toOklab(first), toOklab(second))
    fromOklab((x._1 * share + y._1 * (1 - share), x._2 * share + y._2 * (1 - share), x._3 * share + y._3 * (1 - share)))

  private def luminance(colour: Rgb): Double =
    0.2126 * toLinear(colour._1) + 0.7152 * toLinear(colour._2) + 0.0722 * toLinear(colour._3)

  private def contrast(a: Rgb, b: Rgb): Double =
    val (x, y) = (luminance(a), luminance(b))
    (max(x, y) + 0.05) / (min(x, y) + 0.05)

  // `--deep-brand`: the brand with its lightness and chroma capped, as common.css writes it.
  private def deep(brand: Rgb): Rgb =
    val (lightness, a, b) = toOklab(brand)
    val chroma = math.hypot(a, b)
    val scale = if chroma > 0.1 then 0.1 / chroma else 1.0
    fromOklab((min(lightness, 0.42), a * scale, b * scale))

  // The extremes of the page per scheme, as common.css mixes them (a test below pins its formulas): in the light scheme the
  // text is hardest to read where the page is darkest (the fold, the rise), in the dark one where it is lightest (the glow).
  private final case class Page(points: Vector[Rgb], ink: Rgb, muted: Rgb, card: Rgb)

  // The shares of each surface (`--paper-mix`, `--night-mix`, `--fold-mix`, `--glow-mix`), read from what ThemeCss writes.
  private def shares(surface: Surface): Map[String, Double] =
    val css = ThemeCss.generatePartial(ThemePresets.all.head.tokens, ThemeOverrides.empty.copy(surface = Some(surface)))
    "--([a-z]+)-mix:(\\d+)%;".r.findAllMatchIn(css).map(found => found.group(1) -> found.group(2).toDouble / 100).toMap

  private def papers(brand: String, surface: Surface): (Rgb, Rgb) =
    val css = ThemeCss.generate(
      ResolvedTokens(
        brand = BrandColor.parse(brand).toOption.get,
        shape = Shape.soft,
        surface = surface,
        mode = Mode.auto,
        background = Background.glow,
      ),
    )
    def read(name: String) = rgb(s"$name:(#[0-9a-f]{6});".r.findFirstMatchIn(css).get.group(1))
    (read("--paper"), read("--paper-low"))

  private def page(colour: String, surface: Surface, dark: Boolean): Page =
    val brand = rgb(colour)
    val share = shares(surface)
    if dark then
      Page(
        points = Vector(mix(deep(brand), share("night"), rgb("#070707")), mix(deep(brand), share("glow"), rgb("#2a2825"))),
        ink = rgb("#f5f2ec"),
        muted = mix(brand, 0.10, rgb("#c8c3b9")),
        card = mix(deep(brand), 0.11, rgb("#100f0e")),
      )
    else
      val (paper, low) = papers(colour, surface)
      Page(
        points = Vector(mix(brand, share("paper"), paper), mix(brand, share("fold"), low), mix(brand, share("fold") * 2, low)),
        ink = mix(deep(brand), 0.22, rgb("#14120f")),
        muted = mix(deep(brand), 0.20, rgb("#48443d")),
        card = rgb("#fffdfa"),
      )

  // The built-in brands, and vivid ones a tenant may set, which are harder on the text and on the card.
  private val vivid = Vector("#ff6b4a", "#5b5bd6", "#0e9f8e", "#f5c518", "#b4348a")
  private val brands = ThemePresets.all.map(preset => preset.id -> preset.tokens.brand.value) ++ vivid.map(brand => brand -> brand)
  private val cases =
    for
      (id, brand) <- brands
      surface <- Surface.values.toVector
      dark <- Vector(false, true)
    yield (s"$id/$surface/${if dark then "dark" else "light"}", page(brand, surface, dark))

  // On a phone the whole form lies on the page, so every text of it must be readable on any point of the page: 4.5:1.
  private val textContrast = 4.5

  def spec = suite("Background")(
    suite("the preset's CSS")(
      test("glow is what common.css paints already, so a theme on glow writes no page background") {
        val css = ThemeCss.generate(ResolvedTokens(ThemePresets.all.head.tokens.brand, Shape.soft, Surface.bold, Mode.auto, Background.glow))
        assertTrue(!css.contains("--page-bg"), !css.contains("--page-tint"))
      },
      test("the other backgrounds replace only what the body paints, out of the light and shade common.css mixes from the brand") {
        def css(background: Background) =
          ThemeCss.generate(ThemePresets.all.head.tokens.copy(background = background))
        assertTrue(
          css(Background.flat).contains("--page-bg:var(--grain),var(--page);"),
          css(Background.linear).contains("linear-gradient(135deg,var(--glow),transparent 58%),linear-gradient(315deg,var(--rise),transparent 62%)"),
          css(Background.horizon).contains("radial-gradient(140% 62% at 50% 112%,var(--rise),transparent 78%)"),
        )
      },
      test("a client override of the background resets the preset explicitly, the glow included, with common.css's own formula") {
        val base = ThemePresets.all.head.tokens.copy(background = Background.horizon)
        def painted(css: String) = "--page-bg:([^;]+);".r.findFirstMatchIn(css).map(_.group(1).replaceAll("\\s*,\\s*", ",").trim)
        def partial(background: Background) =
          painted(ThemeCss.generatePartial(base, ThemeOverrides.empty.copy(background = Some(background))))
        val foundation = painted(ThemeCss.baseStylesheet.replace("--page-bg: ", "--page-bg:"))
        assertTrue(
          partial(Background.glow) == foundation,
          Background.values.map(partial).distinct.length == Background.values.length,
        )
      },
      test("a surface or brand override leaves the background alone: it is mixed from the variables they change") {
        val base = ThemePresets.all.head.tokens.copy(background = Background.linear)
        assertTrue(!ThemeCss.generatePartial(base, ThemeOverrides.empty.copy(surface = Some(Surface.neutral))).contains("--page-bg"))
      },
      test("a brand override writes no background: the tint is mixed from var(--brand)") {
        val base = ResolvedTokens(ThemePresets.all.head.tokens.brand, Shape.soft, Surface.soft, Mode.auto, Background.linear)
        val css = ThemeCss.generatePartial(base, ThemeOverrides(BrandColor.parse("#112233").toOption, None, None, None, None))
        assertTrue(!css.contains("--page-bg"))
      },
    ),
    suite("the built-in presets")(
      test("every preset is the bold page under the glow, so it is what common.css paints, in its own brand") {
        assertTrue(
          ThemePresets.all.forall(_.tokens.background == Background.glow),
          ThemePresets.all.forall(_.tokens.surface == Surface.bold),
        )
      },
      test("the page colours this spec checks are the ones common.css defines") {
        val css = ThemeCss.baseStylesheet
        assertTrue(
          css.contains("--deep-brand: oklch(from var(--brand) min(l, 0.42) min(c, 0.1) h);"),
          css.contains("--page-light: color-mix(in oklab, var(--brand) var(--paper-mix), var(--paper));"),
          css.contains("--page-dark: color-mix(in oklab, var(--deep-brand) var(--night-mix), #070707);"),
          css.contains("--glow-dark: color-mix(in oklab, var(--deep-brand) var(--glow-mix), #2a2825);"),
          css.contains("--fold: light-dark(color-mix(in oklab, var(--brand) var(--fold-mix), var(--paper-low)), #040404);"),
          css.contains("--rise: light-dark(color-mix(in oklab, var(--brand) calc(var(--fold-mix) * 2), var(--paper-low)), var(--glow-dark));"),
          css.contains("--ink: light-dark(color-mix(in oklab, var(--deep-brand) 22%, #14120f), #f5f2ec);"),
          css.contains(
            "--text-muted: light-dark(color-mix(in oklab, var(--deep-brand) 20%, #48443d), color-mix(in oklab, var(--brand) 10%, #c8c3b9));",
          ),
          css.contains("--sheet: light-dark(#fffdfa, color-mix(in oklab, var(--deep-brand) 11%, #100f0e));"),
          css.contains("--page-ink: light-dark(color-mix(in oklab, var(--deep-brand) 22%, #14120f), #f5f2ec);"),
          Seq("--paper-mix: 5%;", "--night-mix: 17%;", "--fold-mix: 12%;", "--glow-mix: 88%;").forall(css.contains),
          css.contains("background: var(--page-bg);"),
        )
      },
      test("a theme is decoded with its background, and an unknown one is refused") {
        val tokens =
          ThemeTokens(base = "fintech", overrides = Some(ThemeOverrides(None, None, None, None, Some(Background.horizon))), variables = None)
        assertTrue(
          tokens.toJson == """{"base":"fintech","overrides":{"background":"horizon"}}""",
          tokens.toJson.fromJson[ThemeTokens] == Right(tokens),
          """{"base":"studio","overrides":{"background":"aurora"}}""".fromJson[ThemeTokens].isLeft,
        )
      },
    ),
    suite("contrast")(
      test("every text keeps 4.5:1 on the hardest point of the page, for every built-in brand, surface and scheme") {
        val weak =
          for
            (label, here) <- cases
            (text, colour) <- Vector("ink" -> here.ink, "muted" -> here.muted)
            point <- here.points
            ratio = contrast(point, colour)
            if ratio < textContrast
          yield f"$label $text $ratio%.2f"
        assertTrue(weak == Vector.empty[String])
      },
      test("and on the card") {
        val weak = cases.filter((_, here) => min(contrast(here.card, here.ink), contrast(here.card, here.muted)) < textContrast).map(_._1)
        assertTrue(weak == Vector.empty[String])
      },
    ),
  )
