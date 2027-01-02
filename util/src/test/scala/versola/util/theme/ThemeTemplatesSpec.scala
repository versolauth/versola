package versola.util.theme

import zio.test.*

object ThemeTemplatesSpec extends ZIOSpecDefault:
  private val picture = "url\\(\"data:image/avif;base64,[A-Za-z0-9+/=]+\"\\)".r

  def spec = suite("ThemeTemplates")(
    test("lists the ready-made looks, each with a name in both languages, and none shares an id with a built-in theme") {
      assertTrue(
        ThemeTemplates.all.map(_.id) == Vector("cosmos", "marble", "gold", "sapphire", "silk", "titanium", "emerald"),
        ThemeTemplates.all.forall(template => template.title.contains("en") && template.title.contains("ru")),
        ThemeTemplates.all.forall(template => ThemePresets.find(template.id).isEmpty),
      )
    },
    test("each is CSS short enough to edit: it names the foundation and its pictures instead of carrying them") {
      TestResult.allSuccesses(ThemeTemplates.all.map(template =>
        assertTrue(
          template.css.startsWith("""@import "versola:base.css";"""),
          template.css.length < 12000,
          !template.css.contains("base64"),
          !template.css.contains("<"),
          template.css.count(_ == '{') == template.css.count(_ == '}'),
        ),
      ))
    },
    test("each renders to a page that is the foundation, then its CSS, with its four pictures inside and nothing left to fetch") {
      TestResult.allSuccesses(ThemeTemplates.all.map: template =>
        val css = ThemeCss.page(tokens = None, css = template.css, overrides = None)
        val own = css.drop(ThemeCss.baseStylesheet.length)
        assertTrue(
          css.startsWith(ThemeCss.baseStylesheet),
          !css.contains("versola:"),
          !css.contains("@import"),
          "url\\(".r.findAllIn(own).size == 4,
          picture.findAllIn(own).size == 4,
        ))
    },
    suite("ThemeResources")(
      test("accepts the quoting CSS allows") {
        val forms = List("""url("versola:silk-phone-light.avif")""", "url('versola:silk-phone-light.avif')", "url( versola:silk-phone-light.avif )")
        assertTrue(
          forms.map(ThemeResources.inline).distinct.size == 1,
          ThemeResources.inline(forms.head).startsWith("""url("data:image/avif;base64,"""),
          ThemeResources.inline("@import  'versola:base.css' ;") == ThemeCss.baseStylesheet,
        )
      },
      test("writes each thing once however often it is named, so a short stylesheet stays a bounded page") {
        val name = "versola:titanium-desk-dark.avif"
        val css = """@import "versola:base.css";""" * 1000 + s"a{background:url($name)}" * 1000
        val page = ThemeResources.inline(css)
        assertTrue(
          picture.findAllIn(page).size == 1,
          page.startsWith(ThemeCss.baseStylesheet),
          page.indexOf("--brand: #0f4450", ThemeCss.baseStylesheet.length) == -1,
          page.contains("a{background:var(--versola-titanium-desk-dark)}"),
          page.length < 300000,
        )
      },
      test("leaves alone a name that is not on the list, so CSS cannot read another file of the build") {
        val css = """@import "versola:other.css";a{background:url("versola:../themes/gold.css")}b{background:url("versola:nope.avif")}"""
        assertTrue(ThemeResources.inline(css) == css)
      },
      test("leaves alone any other address") {
        val css = """a{background:url("https://example.com/versola:gold.png")}b{background:url(data:image/png;base64,AA==)}"""
        assertTrue(ThemeResources.inline(css) == css)
      },
    ),
  )
