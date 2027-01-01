package versola.util.theme

import zio.json.*
import zio.test.*

object ThemeCssSpec extends ZIOSpecDefault:
  private def colour(raw: String): BrandColor =
    BrandColor.parse(raw).getOrElse(throw new IllegalArgumentException(raw))

  private def resolved(
      raw: String,
      shape: Shape = Shape.soft,
      surface: Surface = Surface.bold,
      mode: Mode = Mode.auto,
      background: Background = Background.glow,
  ) =
    ResolvedTokens(colour(raw), shape, surface, mode, background)

  private val base = resolved("#0f4450", surface = Surface.soft, mode = Mode.dark)

  def spec = suite("ThemeCss")(
    suite("BrandColor")(
      test("accepts #rrggbb in either case and keeps it lower case") {
        assertTrue(BrandColor.parse("#FF6B4A") == BrandColor.parse("#ff6b4a"), BrandColor.parse("#ff6b4a").map(_.value) == Right("#ff6b4a"))
      },
      test("refuses anything that is not a six-digit hex colour, so a value cannot open a declaration") {
        val refused =
          List("red", "#fff", "#12345", "#1234567", "ff6b4a", "#ff6b4a;}body{display:none", "url(https://x)", "#ff6b4a ", "", "var(--x)", "#gggggg")
        assertTrue(refused.forall(BrandColor.parse(_).isLeft))
      },
      test("is validated when read from JSON") {
        assertTrue("\"#ff6b4a\"".fromJson[BrandColor].isRight, "\"red\"".fromJson[BrandColor].isLeft)
      },
    ),
    suite("onBrand")(
      test("is white on a dark colour and near-black on a light one") {
        assertTrue(
          ThemeCss.onBrand(colour("#0f4450")) == "#ffffff",
          ThemeCss.onBrand(colour("#5b5bd6")) == "#ffffff",
          ThemeCss.onBrand(colour("#f5c518")) == "#1c1b19",
          ThemeCss.onBrand(colour("#ff6b4a")) == "#1c1b19",
        )
      },
    ),
    suite("indicator")(
      test("keeps every built-in brand visible (3:1) on the light and on the dark card") {
        def lum(colour: String) =
          def part(from: Int) =
            val unit = Integer.parseInt(colour.substring(from, from + 2), 16) / 255.0
            if unit <= 0.03928 then unit / 12.92 else math.pow((unit + 0.055) / 1.055, 2.4)
          0.2126 * part(1) + 0.7152 * part(3) + 0.0722 * part(5)
        def ratio(a: Double, b: Double) = (math.max(a, b) + 0.05) / (math.min(a, b) + 0.05)
        // The lightest the dark card can be: common.css mixes at most 11% of the calmed brand into #100f0e.
        val darkCard = lum("#1c1c1c")
        val weak =
          for
            preset <- ThemePresets.all
            isDark <- List(false, true)
            shown = ThemeCss.indicator(preset.tokens.brand, isDark)
            if ratio(lum(shown), if isDark then darkCard else 1.0) < 3.0
          yield s"${preset.id}/${if isDark then "dark" else "light"}"
        assertTrue(weak.isEmpty)
      },
      test("leaves a brand that is already visible alone") {
        assertTrue(ThemeCss.indicator(colour("#0f4450"), dark = false) == "#0f4450")
      },
      test("is the same calm lightness on the dark card for a neon brand and for a black one") {
        assertTrue(ThemeCss.indicator(colour("#b6ff00"), dark = true) == "#a1bc7e", ThemeCss.indicator(colour("#000000"), dark = true) == "#b1b1b1")
      },
      test("darkens yellow on the light card and lightens near-black on the dark one") {
        assertTrue(ThemeCss.indicator(colour("#f5c518"), dark = false) != "#f5c518", ThemeCss.indicator(colour("#14130f"), dark = true) != "#14130f")
      },
      test("is written as --focus for both schemes") {
        val brand = colour("#f5c518")
        val (light, dark) = (ThemeCss.indicator(brand, dark = false), ThemeCss.indicator(brand, dark = true))
        val (onLight, onDark) = (ThemeCss.onBrand(colour(light)), ThemeCss.onBrand(colour(dark)))
        val css = ThemeCss.generate(resolved("#f5c518"))
        assertTrue(
          css.contains(s"@supports (color: light-dark(#000, #fff)){:root{--focus:light-dark($light,$dark);--on-focus:light-dark($onLight,$onDark);}}"),
        )
      },
    ),
    suite("generate")(
      test("writes the brand, the text on it and the corners") {
        val css = ThemeCss.generate(resolved("#ff6b4a", Shape.round))
        assertTrue(
          css.contains("--brand:#ff6b4a;"),
          css.contains("--on-brand:#1c1b19;"),
          css.contains("--rf:18px;--rb:999px;--rs:32px;"),
        )
      },
      test("a bold page and the device's scheme add nothing beyond the colours and corners") {
        val css = ThemeCss.generate(resolved("#0f4450"))
        assertTrue(!css.contains("--page-"), !css.contains("-mix:"), !css.contains("color-scheme"), css.contains("--rf:14px;--rb:14px;--rs:24px;"))
      },
      test("a soft or neutral page takes less of the brand, down to none, in both schemes") {
        val soft = ThemeCss.generate(resolved("#f5c518", surface = Surface.soft))
        val neutral = ThemeCss.generate(resolved("#5b5bd6", surface = Surface.neutral))
        assertTrue(
          soft.contains("--paper-mix:3%;--night-mix:10%;--fold-mix:6%;--glow-mix:48%;"),
          neutral.contains("--paper-mix:0%;--night-mix:0%;--fold-mix:0%;--glow-mix:0%;"),
        )
      },
      test("the paper is warm, cool under a blue brand, and the neutral page's own whatever the brand is") {
        def paper(brand: String, surface: Surface) =
          "--paper:(#[0-9a-f]{6});".r.findFirstMatchIn(ThemeCss.generate(resolved(brand, surface = surface))).map(_.group(1))
        assertTrue(
          paper("#7a3322", Surface.bold).contains("#f6f3ed"),
          paper("#1e2f63", Surface.bold).contains("#f4f5f8"),
          paper("#1e2f63", Surface.soft).contains("#f4f5f8"),
          paper("#7a3322", Surface.neutral).contains("#f4f3f0"),
          paper("#1e2f63", Surface.neutral).contains("#f4f3f0"),
        )
      },
      test("a fixed scheme is written as color-scheme") {
        assertTrue(
          ThemeCss.generate(resolved("#0f4450", mode = Mode.dark)).contains("color-scheme:dark;"),
          ThemeCss.generate(resolved("#0f4450", mode = Mode.light)).contains("color-scheme:light;"),
        )
      },
      test("a fixed scheme also sets the lock marker the forms read to hide the visitor's toggle; auto does not") {
        val dark = ThemeCss.generate(resolved("#0f4450", mode = Mode.dark))
        val light = ThemeCss.generate(resolved("#0f4450", mode = Mode.light))
        val auto = ThemeCss.generate(resolved("#0f4450", mode = Mode.auto))
        assertTrue(
          dark.contains("color-scheme:dark;--scheme-locked:1;"),
          light.contains("color-scheme:light;--scheme-locked:1;"),
          !auto.contains("--scheme-locked"),
          // in the :root rule, not behind @supports: it must hold in every browser
          dark.indexOf("--scheme-locked") < dark.indexOf("@supports"),
        )
      },
      test("is one comment, one rule and one @supports rule, with nothing but the tokens in it") {
        val css = ThemeCss.generate(resolved("#ff6b4a", Shape.sharp, Surface.neutral, Mode.dark))
        assertTrue(css.count(_ == '{') == 3, css.count(_ == '}') == 3, css.linesIterator.size == 3)
      },
      test("keeps every light-dark() inside the @supports rule, so a browser without it keeps the default values") {
        val all =
          for surface <- Surface.values.toList; mode <- Mode.values.toList
          yield ThemeCss.generate(resolved("#f5c518", surface = surface, mode = mode))
        assertTrue(
          all.forall: css =>
            val supported = css.indexOf("@supports (color: light-dark(#000, #fff)){")
            supported > 0 && css.indexOf("light-dark(") > supported,
        )
      },
    ),
    suite("generatePartial")(
      test("is empty when nothing is overridden") {
        assertTrue(ThemeCss.generatePartial(base, ThemeOverrides(brand = None, shape = None, surface = None, mode = None, background = None)) == "")
      },
      test("writes only the variables of the overridden tokens") {
        val css =
          ThemeCss.generatePartial(base, ThemeOverrides(shape = Some(Shape.sharp), brand = None, surface = None, mode = None, background = None))
        assertTrue(
          css.contains("--rf:4px;--rb:4px;--rs:6px;"),
          !css.contains("--brand"),
          !css.contains("--paper"),
          !css.contains("--page-"),
          !css.contains("color-scheme"),
        )
      },
      test("a brand override writes the brand, the text on it, the focus ring and its paper, but not how much of it the page takes") {
        val css = ThemeCss.generatePartial(
          base,
          ThemeOverrides(brand = Some(colour("#f5c518")), shape = None, surface = None, mode = None, background = None),
        )
        assertTrue(
          css.contains("--brand:#f5c518;--on-brand:#1c1b19;"),
          css.contains("--focus:light-dark("),
          css.contains("--on-focus:light-dark("),
          css.contains("--paper:#f6f3ed;"),
          !css.contains("-mix:"),
          !css.contains("--page-"),
        )
      },
      test("bold is written out, so it undoes a soft or neutral theme under it") {
        val css =
          ThemeCss.generatePartial(base, ThemeOverrides(surface = Some(Surface.bold), brand = None, shape = None, mode = None, background = None))
        assertTrue(css.contains("--paper:#f4f5f8;"), css.contains("--paper-mix:5%;--night-mix:17%;--fold-mix:12%;--glow-mix:88%;"))
      },
      test("soft and neutral write their page variables") {
        val soft =
          ThemeCss.generatePartial(base, ThemeOverrides(surface = Some(Surface.soft), brand = None, shape = None, mode = None, background = None))
        val neutral =
          ThemeCss.generatePartial(base, ThemeOverrides(surface = Some(Surface.neutral), brand = None, shape = None, mode = None, background = None))
        assertTrue(
          soft.contains("--paper-mix:3%;"),
          neutral.contains("--paper-mix:0%;"),
          neutral.contains("--paper:#f4f3f0;"),
        )
      },
      test("a brand override on a neutral theme keeps the neutral paper") {
        val neutral = base.copy(surface = Surface.neutral)
        val css = ThemeCss.generatePartial(neutral, ThemeOverrides.empty.copy(brand = Some(colour("#1e2f63"))))
        assertTrue(css.contains("--paper:#f4f3f0;"))
      },
      test("auto mode is written, so it undoes a forced scheme under it") {
        val css =
          ThemeCss.generatePartial(base, ThemeOverrides(mode = Some(Mode.auto), brand = None, shape = None, surface = None, background = None))
        val dark =
          ThemeCss.generatePartial(base, ThemeOverrides(mode = Some(Mode.light), brand = None, shape = None, surface = None, background = None))
        assertTrue(css.contains("color-scheme:light dark;"), dark.contains("color-scheme:light;"))
      },
      test("a mode override sets or resets the lock marker, so a client can lock an auto theme or unlock a locked one") {
        def partial(mode: Mode) =
          ThemeCss.generatePartial(base, ThemeOverrides(mode = Some(mode), brand = None, shape = None, surface = None, background = None))
        val unlockedBase = ThemeCss.generatePartial(
          base,
          ThemeOverrides(shape = Some(Shape.sharp), brand = None, surface = None, mode = None, background = None),
        )
        assertTrue(
          partial(Mode.auto).contains("color-scheme:light dark;--scheme-locked:0;"),
          partial(Mode.dark).contains("color-scheme:dark;--scheme-locked:1;"),
          partial(Mode.light).contains("color-scheme:light;--scheme-locked:1;"),
          // no mode override: the marker of the theme underneath stays untouched
          !unlockedBase.contains("--scheme-locked"),
        )
      },
      test("is one rule, so it can be appended to a stylesheet") {
        val css = ThemeCss.generatePartial(
          base,
          ThemeOverrides(
            brand = Some(colour("#f5c518")),
            shape = Some(Shape.round),
            surface = Some(Surface.neutral),
            mode = Some(Mode.dark),
            background = None,
          ),
        )
        assertTrue(css.count(_ == '{') == 1, css.count(_ == '}') == 1, css.endsWith("}"))
      },
    ),
    suite("baseStylesheet")(
      test("loads the foundation stylesheet from the classpath: non-empty and defining the :root variables") {
        assertTrue(ThemeCss.baseStylesheet.nonEmpty, ThemeCss.baseStylesheet.contains(":root"), ThemeCss.baseStylesheet.contains("--glow"))
      },
    ),
    suite("page")(
      test("a theme with tokens is the foundation, the five values, the token overrides, its own CSS, then what the client overrides") {
        val tokens = ThemeTokens(base = "versola", overrides = None, variables = Some(Map("--rs" -> VariableValue.Single("8px"))))
        val client = ThemeOverrides.empty.copy(brand = BrandColor.parse("#112233").toOption)
        val css = ThemeCss.page(tokens = Some(tokens), css = ".custom{}", overrides = Some(client))
        val values = css.indexOf(ThemeCss.generate(resolved("#0f4450")))
        val variables = css.indexOf("--rs:8px;")
        val own = css.indexOf(".custom{}")
        assertTrue(
          css.startsWith(ThemeCss.baseStylesheet),
          values >= ThemeCss.baseStylesheet.length,
          values < variables,
          variables < own,
          own < css.indexOf("--brand:#112233;"),
        )
      },
      test("adds nothing for what a theme does not set") {
        val css = ThemeCss.page(tokens = Some(ThemeTokens(base = "versola", overrides = None, variables = None)), css = "", overrides = None)
        assertTrue(!css.contains("token overrides */"), !css.contains("client overrides"), !css.endsWith("\n"))
      },
      test("a base this build does not know gives the default look, with the theme's CSS and the client's overrides on it") {
        val tokens = ThemeTokens(base = "from-the-future", overrides = None, variables = None)
        val client = ThemeOverrides.empty.copy(shape = Some(Shape.sharp))
        val css = ThemeCss.page(tokens = Some(tokens), css = ".custom{}", overrides = Some(client))
        assertTrue(css.startsWith(s"${ThemeCss.baseStylesheet}\n.custom{}\n"), css.contains("--rf:4px;"))
      },
      test("a theme without tokens is its CSS alone, and a client's overrides do not apply to it") {
        val client = ThemeOverrides.empty.copy(brand = BrandColor.parse("#112233").toOption, shape = Some(Shape.sharp), mode = Some(Mode.dark))
        assertTrue(ThemeCss.page(tokens = None, css = "STYLESHEET{}", overrides = Some(client)) == "STYLESHEET{}")
      },
      test("neither tokens nor CSS is the foundation") {
        assertTrue(ThemeCss.page(tokens = None, css = "", overrides = None) == ThemeCss.baseStylesheet)
      },
      test("writes in what the CSS names, for a theme of either kind") {
        val named = """.x{background:url("versola:gold-desk-dark.avif")}"""
        val alone = ThemeCss.page(tokens = None, css = named, overrides = None)
        val based = ThemeCss.page(tokens = Some(ThemeTokens(base = "versola", overrides = None, variables = None)), css = named, overrides = None)
        assertTrue(alone.contains("data:image/avif;base64,"), based.contains("data:image/avif;base64,"), !alone.contains("versola:"))
      },
      test("CSS that imports the foundation does not undo the tokens of the theme it is on") {
        val tokens = ThemeTokens(base = "studio", overrides = None, variables = None)
        val css = ThemeCss.page(tokens = Some(tokens), css = """@import "versola:base.css";""" + "\n.x{top:0}", overrides = None)
        assertTrue(
          css.startsWith(ThemeCss.baseStylesheet),
          css.indexOf("--brand: #0f4450;", ThemeCss.baseStylesheet.length) == -1,
          !css.contains("@import"),
          css.endsWith(".x{top:0}"),
        )
      },
      test("a card colour set in the CSS is drawn under the form on a phone too, unless the CSS decides that itself") {
        val based = Some(ThemeTokens(base = "versola", overrides = None, variables = None))
        val own = ":root{--sheet:#101418;--ink:#f5f5f5}"
        val phone = ":root{--sheet-phone:var(--sheet);--sheet-phone-gap:20px;}"
        val withFoundation = """@import "versola:base.css";""" + own
        assertTrue(
          ThemeCss.page(tokens = based, css = own, overrides = None).endsWith(phone),
          ThemeCss.page(tokens = None, css = withFoundation, overrides = None).endsWith(phone),
          ThemeCss.page(tokens = None, css = own, overrides = None) == own,
          !ThemeCss.page(tokens = based, css = s"$own:root{--sheet-phone:transparent}", overrides = None).contains(phone),
          !ThemeCss.page(tokens = based, css = ".x{--sheet-line:red}", overrides = None).contains(phone),
        )
      },
    ),
    suite("ThemePresets")(
      test("lists the built-in themes, each once, with the default among them") {
        assertTrue(
          ThemePresets.all.map(_.id) ==
            Vector("versola", "studio", "fintech", "wellness", "editorial", "sunny", "berry"),
          ThemePresets.find(ThemePresets.DefaultId).isDefined,
          ThemePresets.all.forall(p => p.title.contains("en") && p.title.contains("ru")),
        )
      },
      test("pins each built-in theme to the website's list, and none of them fixes a colour scheme") {
        // versolauth/versola-website src/lib/theme-presets.ts is a port of this list: a change here is a change there.
        val expected = Vector(
          ("versola", "#0f4450", Shape.soft, Surface.bold, Background.glow),
          ("studio", "#7a3322", Shape.soft, Surface.bold, Background.glow),
          ("fintech", "#1e2f63", Shape.soft, Surface.bold, Background.glow),
          ("wellness", "#1f4a3b", Shape.round, Surface.bold, Background.glow),
          ("editorial", "#1b1a17", Shape.sharp, Surface.bold, Background.glow),
          ("sunny", "#6b4a1e", Shape.soft, Surface.bold, Background.glow),
          ("berry", "#4f1f3b", Shape.round, Surface.bold, Background.glow),
        )
        assertTrue(
          ThemePresets.all.map(p => (p.id, p.tokens.brand.value, p.tokens.shape, p.tokens.surface, p.tokens.background)) == expected,
          ThemePresets.all.forall(_.tokens.mode == Mode.auto),
        )
      },
      test("the default preset is what common.css already looks like") {
        val css = ThemeCss.generate(ThemePresets.all.head.tokens)
        assertTrue(css.contains("--brand:#0f4450;"), css.contains("--rf:14px;--rb:14px;--rs:24px;"), !css.contains("--page-"))
      },
      test("resolves a base with its overrides laid over it") {
        val tokens = ThemeTokens(
          base = "studio",
          overrides = Some(ThemeOverrides(
            brand = BrandColor.parse("#112233").toOption,
            mode = Some(Mode.dark),
            shape = None,
            surface = None,
            background = None,
          )),
          variables = None,
        )
        assertTrue(
          ThemePresets.resolve(tokens) == Right(ResolvedTokens(colour("#112233"), Shape.soft, Surface.bold, Mode.dark, Background.glow)),
          ThemePresets.resolve(ThemeTokens(base = "studio", overrides = None, variables = None)).map(_.brand) == Right(colour("#7a3322")),
        )
      },
      test("refuses a base that is not built in, without echoing it") {
        val hostile = ThemePresets.resolve(ThemeTokens(base = "<script>alert(1)</script>", overrides = None, variables = None))
        assertTrue(
          ThemePresets.resolve(ThemeTokens(base = "nope", overrides = None, variables = None)).isLeft,
          hostile.isLeft,
          hostile.left.exists(!_.contains("script")),
        )
      },
    ),
    suite("JSON")(
      test("tokens round-trip, with absent overrides left out") {
        val tokens =
          ThemeTokens(
            base = "fintech",
            overrides = Some(ThemeOverrides(shape = Some(Shape.sharp), brand = None, surface = None, mode = None, background = None)),
            variables = None,
          )
        assertTrue(tokens.toJson == """{"base":"fintech","overrides":{"shape":"sharp"}}""", tokens.toJson.fromJson[ThemeTokens] == Right(tokens))
      },
      test("a theme saved without overrides reads back with none") {
        assertTrue("""{"base":"studio"}""".fromJson[ThemeTokens] == Right(ThemeTokens(base = "studio", overrides = None, variables = None)))
      },
      test("refuses an unknown shape, surface or mode") {
        assertTrue(
          """{"base":"studio","overrides":{"shape":"oval"}}""".fromJson[ThemeTokens].isLeft,
          """{"base":"studio","overrides":{"surface":"glass"}}""".fromJson[ThemeTokens].isLeft,
          """{"base":"studio","overrides":{"mode":"sepia"}}""".fromJson[ThemeTokens].isLeft,
        )
      },
    ),
  )
