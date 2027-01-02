package versola.util.theme

import java.nio.charset.StandardCharsets

/** Turns theme tokens into the few CSS variables the login forms are built on (see `forms/common.css`).
  * Everything written is a fixed string or a validated [[BrandColor]], never free text.
  */
object ThemeCss:

  private val BaseStylesheetResource = "versola/forms/common.css"

  /** The foundation stylesheet every token theme is composed on (the login forms' `common.css`). It is a classpath resource
    * of this module, generated from `central-ui/forms/common.css` by `npm run build:forms`, and not the stored `default`
    * theme: that one is an ordinary token theme the operator edits. Read once; a build without it fails loudly rather
    * than serving unstyled pages.
    */
  lazy val baseStylesheet: String =
    val stream = Option(getClass.getClassLoader.getResourceAsStream(BaseStylesheetResource)).getOrElse:
      throw IllegalStateException(s"Classpath resource $BaseStylesheetResource is missing: run `npm run build:forms` in central-ui before building")
    try new String(stream.readAllBytes(), StandardCharsets.UTF_8)
    finally stream.close()

  private val Ink = "#1c1b19"
  private val White = "#ffffff"

  // Radius of fields, buttons and the card.
  private def corners(shape: Shape): (String, String, String) = shape match
    case Shape.round => ("18px", "999px", "32px")
    case Shape.soft => ("14px", "14px", "24px")
    case Shape.sharp => ("4px", "4px", "6px")

  // WCAG relative luminance of an sRGB colour.
  private def luminance(red: Int, green: Int, blue: Int): Double =
    def channel(value: Int): Double =
      val unit = value / 255.0
      if unit <= 0.03928 then unit / 12.92 else math.pow((unit + 0.055) / 1.055, 2.4)
    0.2126 * channel(red) + 0.7152 * channel(green) + 0.0722 * channel(blue)

  private def luminance(colour: BrandColor): Double =
    def part(from: Int) = Integer.parseInt(colour.value.substring(from, from + 2), 16)
    luminance(part(1), part(3), part(5))

  private def contrast(a: Double, b: Double): Double =
    (math.max(a, b) + 0.05) / (math.min(a, b) + 0.05)

  private val inkLuminance = luminance(0x1c, 0x1b, 0x19)

  /** White or near-black, whichever reads better on the colour (WCAG contrast). */
  def onBrand(colour: BrandColor): String =
    val own = luminance(colour)
    if contrast(own, 1.0) >= contrast(own, inkLuminance) then White else Ink

  // The light card the brand colour is drawn on, taken as white: the lightest it can be.
  private val lightCard = 1.0

  private def srgbToLinear(value: Int): Double =
    val unit = value / 255.0
    if unit <= 0.04045 then unit / 12.92 else math.pow((unit + 0.055) / 1.055, 2.4)

  private def linearToSrgb(value: Double): Int =
    val clamped = math.max(0.0, math.min(1.0, value))
    val unit = if clamped <= 0.0031308 then clamped * 12.92 else 1.055 * math.pow(clamped, 1 / 2.4) - 0.055
    math.round(unit * 255).toInt

  private def toOklab(red: Int, green: Int, blue: Int): (Double, Double, Double) =
    val (r, g, b) = (srgbToLinear(red), srgbToLinear(green), srgbToLinear(blue))
    val l = math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b)
    val m = math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b)
    val s = math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b)
    (
      0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s,
      1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s,
      0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s,
    )

  private def fromOklab(lightness: Double, a: Double, b: Double): (Int, Int, Int) =
    val l = math.pow(lightness + 0.3963377774 * a + 0.2158037573 * b, 3)
    val m = math.pow(lightness - 0.1055613458 * a - 0.0638541728 * b, 3)
    val s = math.pow(lightness - 0.0894841775 * a - 1.2914855480 * b, 3)
    (
      linearToSrgb(4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s),
      linearToSrgb(-1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s),
      linearToSrgb(-0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s),
    )

  private def oklab(colour: BrandColor): (Double, Double, Double) =
    def part(from: Int) = Integer.parseInt(colour.value.substring(from, from + 2), 16)
    toOklab(part(1), part(3), part(5))

  // WCAG asks 3:1 of a focus indicator and of a ticked box against what surrounds it.
  private val indicatorContrast = 3.0

  private def hex(red: Int, green: Int, blue: Int): String = f"#$red%02x$green%02x$blue%02x"

  // The indicator of the dark scheme is the brand's hue at this lightness and at most this chroma (oklab): soft on a
  // near-black card whatever the brand is, a neon one and a black one alike.
  private val nightLightness = 0.76
  private val nightChroma = 0.09

  /** The brand as rings and ticks show it. On the light card it is the colour itself, moved towards black until it can be
    * seen: a pale brand such as yellow vanishes on white. On the dark one it is its hue, light and calm.
    */
  def indicator(colour: BrandColor, dark: Boolean): String =
    if dark then
      val (_, a, b) = oklab(colour)
      val scale = math.min(1.0, nightChroma / math.max(math.hypot(a, b), 1e-6))
      val (red, green, blue) = fromOklab(nightLightness, a * scale, b * scale)
      hex(red, green, blue)
    else
      def part(from: Int) = Integer.parseInt(colour.value.substring(from, from + 2), 16)
      def mixed(step: Int) =
        def channel(value: Int) = (value * (20 - step) / 20.0).round.toInt
        (channel(part(1)), channel(part(3)), channel(part(5)))
      val enough = (0 to 20).iterator.map(mixed).find((r, g, b) => contrast(luminance(r, g, b), lightCard) >= indicatorContrast)
      val (r, g, b) = enough.getOrElse(mixed(20))
      hex(r, g, b)

  private def onIndicator(indicatorColour: String): String =
    BrandColor.parse(indicatorColour).fold(_ => White, onBrand)

  private def focus(colour: BrandColor): String =
    val (light, dark) = (indicator(colour, dark = false), indicator(colour, dark = true))
    s"--focus:light-dark($light,$dark);--on-focus:light-dark(${onIndicator(light)},${onIndicator(dark)});"

  // How much of the brand the page and its light take, as common.css mixes them: `bold` is what common.css declares.
  private def surface(surface: Surface): String = surface match
    case Surface.bold => "--paper-mix:5%;--night-mix:17%;--fold-mix:12%;--glow-mix:88%;"
    case Surface.soft => "--paper-mix:3%;--night-mix:10%;--fold-mix:6%;--glow-mix:48%;"
    case Surface.neutral => "--paper-mix:0%;--night-mix:0%;--fold-mix:0%;--glow-mix:0%;"

  // A brand this blue (oklab b) turns warm paper grey, so its paper is cool.
  private val blueBrand = -0.025

  // The paper of the light scheme, and the pearl of the dark scheme's button. The neutral page has no colour to follow.
  private def paper(brand: BrandColor, surface: Surface): String =
    if surface == Surface.neutral then "--paper:#f4f3f0;--paper-low:#e9e7e2;--pearl:#f4efe5;"
    else if oklab(brand)._3 < blueBrand then "--paper:#f4f5f8;--paper-low:#eff2f6;--pearl:#eef1f6;"
    else "--paper:#f6f3ed;--paper-low:#f1ebe0;--pearl:#f4efe5;"

  private val SupportsLightDark = "@supports (color: light-dark(#000, #fff))"

  /** `--page-bg` is the one variable `body` paints (common.css), and the only one a background replaces. Its light and its
    * shade (`--glow`, `--fold`, `--rise`) are mixed from the brand by common.css, in the strength of the surface.
    */
  private def background(background: Background): String = background match
    // The formula is common.css's own (a test keeps them equal).
    case Background.glow =>
      "--page-bg:var(--grain),radial-gradient(130% 75% at 88% -18%,var(--glow),color-mix(in oklab,var(--glow) 62%,transparent) 30%," +
        "color-mix(in oklab,var(--glow) 24%,transparent) 55%,transparent 85%)," +
        "linear-gradient(200deg,transparent 30%,color-mix(in oklab,var(--fold) 45%,transparent) 68%,var(--fold)),var(--page);"
    case Background.linear =>
      "--page-bg:var(--grain),linear-gradient(135deg,var(--glow),transparent 58%),linear-gradient(315deg,var(--rise),transparent 62%),var(--page);"
    case Background.horizon => "--page-bg:var(--grain),radial-gradient(140% 62% at 50% 112%,var(--rise),transparent 78%),var(--page);"
    case Background.flat => "--page-bg:var(--grain),var(--page);"

  // A fixed scheme also sets `--scheme-locked:1`, which the forms read to hide the visitor's Auto / Light / Dark toggle
  // (common.css documents it, default 0). `auto` writes nothing here: the toggle is shown.
  private def scheme(mode: Mode): String = mode match
    case Mode.auto => ""
    case Mode.light => "color-scheme:light;--scheme-locked:1;"
    case Mode.dark => "color-scheme:dark;--scheme-locked:1;"

  /** The block a theme adds after the default stylesheet. A declaration with light-dark() is dropped whole by a browser
    * that does not know it, so those sit in an `@supports` rule; there the default stylesheet's values stay in force.
    * The bold page and the glow are what common.css paints already, so they are left out here.
    */
  def generate(tokens: ResolvedTokens): String =
    val page = if tokens.surface == Surface.bold then "" else surface(tokens.surface)
    val behind = if tokens.background == Background.glow then "" else background(tokens.background)
    val (field, button, card) = corners(tokens.shape)
    s"/* theme tokens: brand ${tokens.brand.value}, ${tokens.shape}, ${tokens.surface} page, ${tokens.background} background, ${tokens.mode} scheme */\n" +
      s":root{--brand:${tokens.brand.value};--on-brand:${onBrand(tokens.brand)};--rf:$field;--rb:$button;--rs:$card;" +
      s"${paper(tokens.brand, tokens.surface)}$page$behind${scheme(tokens.mode)}}\n" +
      s"$SupportsLightDark{:root{${focus(tokens.brand)}}}"

  /** The block a client adds on top of the theme it uses: only the variables its overrides change, empty when it
    * overrides nothing. The page is mixed from `var(--brand)`, so a brand override needs only the paper that suits the
    * new colour; the paper also depends on the surface, so either override writes it, the other value coming from `base`,
    * what the theme resolves to. Every override is written out even when it equals the base.
    */
  def generatePartial(base: ResolvedTokens, overrides: ThemeOverrides): String =
    if overrides.isEmpty then ""
    else
      val brand = overrides.brand.fold("")(colour => s"--brand:${colour.value};--on-brand:${onBrand(colour)};${focus(colour)}")
      val shape = overrides.shape.fold("") { value =>
        val (field, button, card) = corners(value)
        s"--rf:$field;--rb:$button;--rs:$card;"
      }
      val page = overrides.surface.fold("")(surface)
      val sheet = Option
        .when(overrides.brand.isDefined || overrides.surface.isDefined):
          paper(brand = overrides.brand.getOrElse(base.brand), surface = overrides.surface.getOrElse(base.surface))
        .getOrElse("")
      val mode = overrides.mode.fold("") {
        // An `auto` override must also undo a lock the theme set, so the partner can hand the choice to the visitor.
        case Mode.auto => "color-scheme:light dark;--scheme-locked:0;"
        case other => scheme(other)
      }
      val behind = overrides.background.fold("")(background)
      s"/* client overrides on ${base.brand.value}, ${base.shape}, ${base.surface} page, ${base.background} background, ${base.mode} scheme */\n" +
        s":root{$brand$shape$sheet$page$behind$mode}"

  /** The whole stylesheet of a page.
    *
    * A theme with tokens is the foundation (see [[baseStylesheet]]), what the tokens set, the variables it sets one by one,
    * its own CSS, then what the client overrides; each later part wins where it sets the same thing. A base this build does
    * not know (a newer central) adds nothing, so the page has the default look rather than a broken one.
    *
    * A theme without tokens is its CSS alone, which imports the foundation if it builds on it (see [[ThemeResources]]). It has
    * no value a client could override, so overrides do not apply to it. With no CSS either, it is the foundation.
    */
  def page(tokens: Option[ThemeTokens], css: String, overrides: Option[ThemeOverrides]): String =
    val sheets = tokens match
      case None if css.isEmpty => Seq(baseStylesheet)
      case None => Seq(css, if ThemeResources.hasFoundation(css) then phoneCard(css) else "")
      case Some(own) =>
        val base = ThemePresets.resolve(own).toOption.orElse(ThemePresets.default)
        val changed = base.zip(overrides).fold("")(generatePartial)
        // The foundation is there already: a second one after the tokens would undo them.
        Seq(baseStylesheet, tokenBlock(tokens), ThemeResources.withoutFoundation(css), phoneCard(css), changed)
    ThemeResources.inline(sheets.filter(_.nonEmpty).mkString("\n"))

  private val SetsCard = """--sheet\s*:""".r
  private val SetsPhoneCard = """--sheet-phone\s*:""".r

  // A card colour set in the CSS counts like one set as a variable (see [[ThemeVariables.render]]): its text was chosen for it.
  private def phoneCard(css: String): String =
    if SetsCard.findFirstIn(css).isDefined && SetsPhoneCard.findFirstIn(css).isEmpty then s":root{$PhoneCard}" else ""

  /** Draws the card under the form on a phone, where there is none otherwise: its colour, and the room it needs under the logo. */
  private[theme] val PhoneCard = "--sheet-phone:var(--sheet);--sheet-phone-gap:20px;"

  /** Only what the theme's tokens and variables add to the foundation; empty for a theme without tokens. */
  def tokenBlock(tokens: Option[ThemeTokens]): String =
    val block =
      for
        own <- tokens
        resolved <- ThemePresets.resolve(own).toOption
      yield Seq(generate(resolved), ThemeVariables.render(own.variables.getOrElse(Map.empty[String, VariableValue])))
    block.getOrElse(Seq.empty).filter(_.nonEmpty).mkString("\n")
