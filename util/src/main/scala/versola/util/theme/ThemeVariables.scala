package versola.util.theme

import zio.json.ast.Json
import zio.json.{DecoderOps, EncoderOps, JsonCodec, JsonDecoder, JsonEncoder}
import zio.schema.{Schema, derived}

/** What a token's value is, which decides the rule a value must pass. */
enum VariableKind derives JsonCodec, Schema:
  /** `#rgb`, `#rrggbb`, `#rrggbbaa`, a colour name, or `rgb()`, `hsl()`, `oklch()`, `color-mix()` and the like. */
  case colour

  /** A number with `px`, `rem`, `em`, `vw`, `vh` or `%`, or a plain `0`. */
  case length

  /** `none`, or one or more `[inset] x y [blur [spread]] colour` layers. */
  case shadow

  /** A whole number from 100 to 900. */
  case weight

  /** A list of font families by name (system fonts; no web fonts), such as `Georgia, serif`. */
  case font

/** The value of one token: a single value for both colour schemes, or one value per scheme (only for a token that is a
  * pair). In JSON a single value is a string, a pair is `{"light": "...", "dark": "..."}`.
  */
enum VariableValue derives Schema:
  case Single(value: String)
  case Pair(light: String, dark: String)

object VariableValue:
  given JsonCodec[VariableValue] = JsonCodec(
    JsonEncoder[Json].contramap:
      case Single(value) => Json.Str(value)
      case Pair(light, dark) => Json.Obj("light" -> Json.Str(light), "dark" -> Json.Str(dark))
    ,
    JsonDecoder[Json].mapOrFail:
      case Json.Str(value) => Right(Single(value))
      case Json.Obj(fields) =>
        val named = fields.toMap
        (named.get("light"), named.get("dark")) match
          case (Some(Json.Str(light)), Some(Json.Str(dark))) if named.size == 2 => Right(Pair(light, dark))
          case _ => Left("a pair is written {\"light\": \"...\", \"dark\": \"...\"}")
      case _ => Left("a value is a string, or a {\"light\", \"dark\"} pair"),
  )

/** A group of tokens in the editor and the docs. */
case class VariableGroup(
    id: String,
    title: Map[String, String],
) derives JsonCodec, Schema

/** One token a theme may set: what it is, where the editor lists it, what it means (for the UI, in each language) and what
  * the forms paint when it is not set.
  * `default` is the declaration's value as `forms/common.css` writes it (a test keeps the two equal); `start` is a concrete
  * value for the editor to begin from, since a default such as `var(--ink)` is not a colour a picker can show.
  */
case class ThemeVariable(
    name: String,
    group: String,
    kind: VariableKind,
    pair: Boolean,
    description: Map[String, String],
    default: String,
    start: VariableValue,
) derives JsonCodec, Schema

/** The tokens a theme may set, with the groups they are listed in: what the console's editor and the documentation show. */
case class ThemeVariableCatalog(
    groups: Vector[VariableGroup],
    variables: Vector[ThemeVariable],
) derives JsonCodec, Schema

/** The forms' theming API (`forms/common.css`): the CSS variables a theme may set directly, one by one, without
  * writing CSS. What is accepted is limited to this list and to values of the token's kind that cannot leave the
  * declaration they are written into, because they end up in a stylesheet served to every sign-in page.
  * The list is defined here once: central serves it (`GET /configuration/themes/variables`), the console and the
  * documentation read it, and a test keeps it equal to the `:root` of `common.css`.
  */
object ThemeVariables:

  val Groups: Vector[VariableGroup] = Vector(
    VariableGroup(id = "page", title = Map("en" -> "Page", "ru" -> "Страница")),
    VariableGroup(id = "brand", title = Map("en" -> "Brand and logo", "ru" -> "Бренд и логотип")),
    VariableGroup(id = "card", title = Map("en" -> "Card", "ru" -> "Карточка")),
    VariableGroup(id = "text", title = Map("en" -> "Text", "ru" -> "Текст")),
    VariableGroup(id = "fields", title = Map("en" -> "Fields", "ru" -> "Поля")),
    VariableGroup(id = "buttons", title = Map("en" -> "Buttons", "ru" -> "Кнопки")),
    VariableGroup(id = "links", title = Map("en" -> "Links and focus", "ru" -> "Ссылки и фокус")),
    VariableGroup(id = "lines", title = Map("en" -> "Lines", "ru" -> "Линии")),
    VariableGroup(id = "status", title = Map("en" -> "Status and overlays", "ru" -> "Статус и затемнение")),
  )

  private def single(value: String): VariableValue = VariableValue.Single(value)
  private def pair(light: String, dark: String): VariableValue = VariableValue.Pair(light = light, dark = dark)

  // A colour that has one value (for a pair of schemes see `pairColour`).
  private def colour(name: String, group: String, en: String, ru: String, default: String, start: String): ThemeVariable =
    ThemeVariable(
      name = name,
      group = group,
      kind = VariableKind.colour,
      pair = false,
      description = Map("en" -> en, "ru" -> ru),
      default = default,
      start = single(start),
    )

  // A colour that is a light-dark() pair by default: it takes one value, or one per scheme.
  private def pairColour(name: String, group: String, en: String, ru: String, default: String, light: String, dark: String): ThemeVariable =
    ThemeVariable(
      name = name,
      group = group,
      kind = VariableKind.colour,
      pair = true,
      description = Map("en" -> en, "ru" -> ru),
      default = default,
      start = pair(light = light, dark = dark),
    )

  private def of(name: String, group: String, kind: VariableKind, en: String, ru: String, default: String): ThemeVariable =
    ThemeVariable(
      name = name,
      group = group,
      kind = kind,
      pair = false,
      description = Map("en" -> en, "ru" -> ru),
      default = default,
      start = single(default),
    )

  /** The tokens, in the order they are written and listed. */
  val All: Vector[ThemeVariable] = Vector(
    colour(
      "--page-light",
      "page",
      "Page colour in the light scheme",
      "Цвет страницы в светлой теме",
      "color-mix(in oklab, var(--brand) var(--paper-mix), var(--paper))",
      "#eaeae5",
    ),
    colour(
      "--page-dark",
      "page",
      "Page colour in the dark scheme",
      "Цвет страницы в тёмной теме",
      "color-mix(in oklab, var(--deep-brand) var(--night-mix), #070707)",
      "#0a1012",
    ),
    colour(
      "--glow-light",
      "page",
      "Light falling on the page in the light scheme",
      "Свет, падающий на страницу, в светлой теме",
      "#fffdf9",
      "#fffdf9",
    ),
    colour(
      "--glow-dark",
      "page",
      "Light falling on the page in the dark scheme",
      "Свет, падающий на страницу, в темной теме",
      "color-mix(in oklab, var(--deep-brand) var(--glow-mix), #2a2825)",
      "#16414b",
    ),
    colour(
      "--brand",
      "brand",
      "Accent colour; the main button, page tints and focus rings follow it",
      "Фирменный цвет; главная кнопка, оттенки страницы и рамки фокуса следуют за ним",
      "#0f4450",
      "#0f4450",
    ),
    colour("--on-brand", "brand", "Text colour that reads on the accent colour", "Цвет текста, читаемый на фирменном цвете", "#ffffff", "#ffffff"),
    pairColour(
      "--page-ink",
      "brand",
      "Colour of the logo and wordmark above the card",
      "Цвет логотипа и названия над карточкой",
      "light-dark(color-mix(in oklab, var(--deep-brand) 22%, #14120f), #f5f2ec)",
      "#161c1c",
      "#f5f2ec",
    ),
    pairColour(
      "--logo-plate",
      "brand",
      "Plate behind a partner's logo in the app badge and on the consent screen, so a dark logo stays visible",
      "Подложка под логотипом приложения-партнёра на значке и на экране согласия, чтобы тёмный логотип был виден",
      "light-dark(var(--field), rgba(255, 255, 255, 0.94))",
      "#f5f5f2",
      "rgba(255, 255, 255, 0.94)",
    ),
    of("--logo-h", "brand", VariableKind.length, "Height of your logo above the card", "Высота вашего логотипа над карточкой", "40px"),
    pairColour(
      "--sheet",
      "card",
      "Surface of the card; on a phone there is no card until this is set, the form lies on the page",
      "Фон карточки; на телефоне карточки нет, пока он не задан: форма лежит на странице",
      "light-dark(#fffdfa, color-mix(in oklab, var(--deep-brand) 11%, #100f0e))",
      "#fffdfa",
      "#121415",
    ),
    pairColour(
      "--sheet-line",
      "card",
      "Plain border of the card instead of its lit edge",
      "Ровная рамка карточки вместо подсвеченной кромки",
      "transparent",
      "rgba(28, 27, 25, 0.06)",
      "rgba(255, 255, 255, 0.08)",
    ),
    of("--rs", "card", VariableKind.length, "Corner radius of the card", "Скругление углов карточки", "24px"),
    of(
      "--shadow",
      "card",
      VariableKind.shadow,
      "Shadow under the card; none removes it",
      "Тень под карточкой; none убирает её",
      "0 40px 80px -40px var(--shadow-color)",
    ),
    pairColour(
      "--shadow-color",
      "card",
      "Colour of the shadow under the card",
      "Цвет тени под карточкой",
      "light-dark(color-mix(in oklab, var(--brand) 45%, rgba(40, 32, 18, 0.6)), #000000)",
      "rgba(33, 53, 54, 0.78)",
      "#000000",
    ),
    of(
      "--card-w",
      "card",
      VariableKind.length,
      "Width of the card on a desktop; a phone uses the full width",
      "Ширина карточки на компьютере; на телефоне она во всю ширину",
      "460px",
    ),
    of(
      "--card-pad",
      "card",
      VariableKind.length,
      "Side padding inside the card (at most 22px on a phone)",
      "Боковые отступы внутри карточки (на телефоне не больше 22px)",
      "40px",
    ),
    pairColour(
      "--ink",
      "text",
      "Main text colour; links and the secondary button's text follow it unless set",
      "Основной цвет текста; ссылки и текст второстепенной кнопки следуют за ним, пока их не задали",
      "light-dark(color-mix(in oklab, var(--deep-brand) 22%, #14120f), #f5f2ec)",
      "#161c1c",
      "#f5f2ec",
    ),
    pairColour(
      "--text-muted",
      "text",
      "Secondary text: descriptions, hints and labels",
      "Второстепенный текст: описания, подсказки и подписи",
      "light-dark(color-mix(in oklab, var(--deep-brand) 20%, #48443d), color-mix(in oklab, var(--brand) 10%, #c8c3b9))",
      "#404441",
      "#b4b5ad",
    ),
    pairColour(
      "--invert",
      "text",
      "Text colour on the --ink fill, the opposite of --ink",
      "Цвет текста на заливке цветом --ink, противоположный --ink",
      "light-dark(#ffffff, #1c1b19)",
      "#ffffff",
      "#1c1b19",
    ),
    of(
      "--heading-weight",
      "text",
      VariableKind.weight,
      "Weight of the page title, 100 to 900",
      "Насыщенность заголовка страницы, от 100 до 900",
      "500",
    ),
    of(
      "--font",
      "text",
      VariableKind.font,
      "Font of all text: names of fonts installed on the device, no web fonts",
      "Шрифт всего текста: названия шрифтов, установленных на устройстве, без веб-шрифтов",
      "system-ui, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif",
    ),
    pairColour(
      "--field",
      "fields",
      "Fill of fields, code boxes and quiet rows",
      "Заливка полей, ячеек кода и спокойных строк",
      "light-dark(color-mix(in oklab, var(--brand) 3%, #fdfbf7), color-mix(in oklab, var(--deep-brand) 12%, #0d0c0b))",
      "#f5f5f2",
      "#0f1212",
    ),
    pairColour(
      "--field-hover",
      "fields",
      "Fill of a field under the pointer",
      "Заливка поля под курсором",
      "color-mix(in oklab, var(--field) 97%, var(--ink))",
      "#eeece6",
      "#141919",
    ),
    pairColour(
      "--field-focus",
      "fields",
      "Border of the focused field and of the active code box",
      "Рамка поля в фокусе и активной ячейки кода",
      "var(--focus)",
      "#0f4450",
      "#98acb2",
    ),
    pairColour(
      "--placeholder",
      "fields",
      "Placeholder text in empty fields",
      "Подсказка в пустых полях",
      "color-mix(in srgb, var(--text-muted) 70%, transparent)",
      "rgba(64, 68, 66, 0.70)",
      "rgba(179, 181, 172, 0.70)",
    ),
    of("--rf", "fields", VariableKind.length, "Corner radius of fields", "Скругление углов полей", "14px"),
    of("--control-h", "fields", VariableKind.length, "Height of fields and buttons", "Высота полей и кнопок", "56px"),
    pairColour(
      "--btn",
      "buttons",
      "Fill of the main button",
      "Заливка главной кнопки",
      "light-dark(var(--brand), color-mix(in oklab, var(--brand) 7%, var(--pearl)))",
      "#0f4450",
      "#e3e2da",
    ),
    pairColour(
      "--on-btn",
      "buttons",
      "Text colour on the main button",
      "Цвет текста на главной кнопке",
      "light-dark(var(--on-brand), color-mix(in oklab, var(--brand) 20%, #12100d))",
      "#ffffff",
      "#141a19",
    ),
    pairColour(
      "--btn-hover",
      "buttons",
      "Fill of the main button under the pointer",
      "Заливка главной кнопки под курсором",
      "color-mix(in srgb, var(--btn) 88%, var(--sheet))",
      "#2c5a64",
      "#cac9c2",
    ),
    pairColour(
      "--btn-secondary-line",
      "buttons",
      "Plain border of the secondary button instead of its lit edge",
      "Ровная рамка второстепенной кнопки вместо подсвеченной кромки",
      "transparent",
      "#e4e2dc",
      "#343a3e",
    ),
    pairColour(
      "--btn-secondary-ink",
      "buttons",
      "Text of the secondary button, and its border under the pointer",
      "Текст второстепенной кнопки и её рамка под курсором",
      "var(--ink)",
      "#161c1c",
      "#f5f2ec",
    ),
    of("--rb", "buttons", VariableKind.length, "Corner radius of buttons", "Скругление углов кнопок", "14px"),
    pairColour("--link", "links", "Colour of links", "Цвет ссылок", "var(--ink)", "#161c1c", "#f5f2ec"),
    pairColour(
      "--focus",
      "links",
      "Focus rings, ticks and the underline of links; keep it visible on the card",
      "Рамки фокуса, галочки и подчёркивание ссылок; оставьте его заметным на карточке",
      "light-dark(var(--brand), color-mix(in oklab, var(--brand) 42%, white))",
      "#0f4450",
      "#98acb2",
    ),
    pairColour(
      "--on-focus",
      "links",
      "Text colour on the focus colour, such as the tick in a checked box",
      "Цвет текста на цвете фокуса, например галочки в отмеченном поле",
      "light-dark(var(--on-brand), #1c1b19)",
      "#ffffff",
      "#1c1b19",
    ),
    pairColour(
      "--line",
      "lines",
      "Dividers, borders of rows, and the secondary button's border",
      "Разделители, рамки строк и рамка второстепенной кнопки",
      "light-dark(color-mix(in oklab, var(--brand) 14%, #e4ded2), color-mix(in oklab, var(--brand) 26%, #2b2926))",
      "#c5c7bf",
      "#283031",
    ),
    pairColour(
      "--line-strong",
      "lines",
      "Stronger lines: the borders of fields and of a tick box",
      "Заметные линии: рамки полей и переключателя",
      "light-dark(color-mix(in oklab, var(--brand) 26%, #98907f), color-mix(in oklab, var(--brand) 30%, #817b71))",
      "#767c73",
      "#626a67",
    ),
    pairColour(
      "--danger",
      "status",
      "Colour of error text and of an invalid field's border",
      "Цвет текста ошибки и рамки поля с ошибкой",
      "light-dark(#a92a15, #ff8a73)",
      "#a92a15",
      "#ff8a73",
    ),
    colour(
      "--scrim",
      "status",
      "Dim layer behind dialogs and the phone's country sheet",
      "Затемнение за диалогами и списком стран на телефоне",
      "rgba(16, 24, 40, 0.45)",
      "rgba(16, 24, 40, 0.45)",
    ),
  )

  val catalog: ThemeVariableCatalog = ThemeVariableCatalog(groups = Groups, variables = All)

  private val byName: Map[String, ThemeVariable] = All.map(variable => variable.name -> variable).toMap

  def find(name: String): Option[ThemeVariable] = byName.get(name)

  private val MaxLength = 120
  // Letters, digits and the punctuation of colours and lengths: `#fff`, `8px`, `rgb(0 0 0 / 50%)`, `color-mix(in oklab, red 20%, white)`.
  private val Safe = "^[A-Za-z0-9#%.,()\\- +_/]+$".r
  private val Forbidden = List("url(", "expression(", "/*", "*/", "@", "\\", ";", "}", "{", "<", "!")

  /** Why a text cannot be written into a declaration at all, or `None` (the rule every kind starts from). */
  private[theme] def textProblem(value: String): Option[String] =
    val text = value.trim
    val lower = text.toLowerCase
    if text.isEmpty then Some("is empty")
    else if text.length > MaxLength then Some(s"is longer than $MaxLength characters")
    else if Forbidden.exists(lower.contains) then Some("contains something a value may not: ; { } ! @ \\ url( expression( or a comment")
    else if !Safe.matches(text) then Some("contains a character a value may not have: use letters, digits, spaces and # % . , ( ) - + _ /")
    else if text.count(_ == '(') != text.count(_ == ')') then Some("has unbalanced parentheses")
    else None

  private val ColourFunctions = Set("rgb", "rgba", "hsl", "hsla", "hwb", "lab", "lch", "oklab", "oklch", "color-mix", "color", "var")
  private val Hex = "^#(?:[0-9a-fA-F]{3,4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$".r
  private val Word = "^[A-Za-z]+$".r
  private val FunctionCall = "^([a-z-]+)\\(.*\\)$".r
  private val FunctionName = "([A-Za-z-]+)\\(".r
  private val VarCall = "var\\(\\s*--[a-z0-9-]+\\s*\\)".r
  private val Length = "^(?:0|\\d+(?:\\.\\d+)?(?:px|rem|em|vw|vh|%))$".r
  private val Number = "^-?\\d+(?:\\.\\d+)?(?:px|rem|em)?$|^0$".r
  private val FontList = "^[A-Za-z-][A-Za-z0-9 \\-]*(?:, ?[A-Za-z-][A-Za-z0-9 \\-]*)*$".r

  private def colourProblem(text: String): Option[String] =
    val lower = text.toLowerCase
    if Hex.matches(text) || Word.matches(text) then None
    else
      lower match
        case FunctionCall(name) if ColourFunctions.contains(name) =>
          val calls = FunctionName.findAllMatchIn(lower).map(_.group(1)).toList
          val vars = VarCall.findAllMatchIn(lower).size
          if calls.exists(!ColourFunctions.contains(_)) then Some("uses a function that is not a colour function")
          else if calls.count(_ == "var") != vars then Some("uses var() with something other than a --name")
          else None
        case _ => Some("is not a colour: use #rrggbb, a colour name, or rgb(), hsl(), oklch() or color-mix()")

  private def lengthProblem(text: String): Option[String] =
    if Length.matches(text) then None else Some("is not a length: a number with px, rem, em, vw, vh or %, or 0")

  private def weightProblem(text: String): Option[String] =
    text.toIntOption.filter(weight => weight >= 100 && weight <= 900 && text == weight.toString) match
      case Some(_) => None
      case None => Some("is not a weight: a whole number from 100 to 900")

  private def fontProblem(text: String): Option[String] =
    if FontList.matches(text) then None else Some("is not a list of font names separated by commas")

  // Splits at the top level only: a comma or a space inside parentheses belongs to the colour function.
  private def splitTop(text: String, separator: Char): List[String] =
    val parts = List.newBuilder[String]
    val current = new StringBuilder
    var depth = 0
    text.foreach: char =>
      if char == '(' then depth += 1
      if char == ')' then depth -= 1
      if char == separator && depth == 0 then
        parts += current.toString
        current.clear()
      else current += char
    parts += current.toString
    parts.result().map(_.trim).filter(_.nonEmpty)

  private def shadowProblem(text: String): Option[String] =
    if text == "none" then None
    else
      val layers = splitTop(text, ',')
      val problems = layers.flatMap: layer =>
        val words = splitTop(layer, ' ')
        val inset = words.count(_ == "inset")
        val rest = words.filterNot(_ == "inset")
        val lengths = rest.takeWhile(word => Number.matches(word))
        val colours = rest.drop(lengths.size)
        if inset > 1 || lengths.size < 2 || lengths.size > 4 || colours.size != 1 then
          Some("has a shadow layer that is not [inset] x y [blur [spread]] colour")
        else colourProblem(colours.head).map(problem => s"has a shadow colour that $problem")
      if layers.isEmpty || layers.size > 4 then Some("is not none, or one to four shadow layers")
      else problems.headOption

  /** Why a text is not a value of the kind, or `None` when it is. */
  def kindProblem(kind: VariableKind, value: String): Option[String] =
    textProblem(value).orElse:
      val text = value.trim
      kind match
        case VariableKind.colour => colourProblem(text)
        case VariableKind.length => lengthProblem(text)
        case VariableKind.shadow => shadowProblem(text)
        case VariableKind.weight => weightProblem(text)
        case VariableKind.font => fontProblem(text)

  /** Why a value cannot be written for the token, or `None` when it can. */
  def valueProblem(variable: ThemeVariable, value: VariableValue): Option[String] = value match
    case VariableValue.Single(text) => kindProblem(variable.kind, text)
    case VariableValue.Pair(light, dark) =>
      if !variable.pair then Some("takes one value for both schemes, not a light and a dark one")
      else
        kindProblem(variable.kind, light).map(problem => s"(light) $problem").orElse(kindProblem(variable.kind, dark).map(problem =>
          s"(dark) $problem",
        ))

  /** The first reason the variables cannot be stored, naming the variable. */
  def validate(variables: Map[String, VariableValue]): Either[String, Unit] =
    variables.keys.toList.sorted.find(!byName.contains(_)) match
      case Some(unknown) => Left(s"'$unknown' is not a variable a theme may set; allowed: ${All.map(_.name).mkString(", ")}")
      case None =>
        val problems = All.flatMap(variable =>
          variables.get(variable.name).flatMap(value => valueProblem(variable, value).map(problem => s"${variable.name} $problem")),
        )
        problems.headOption.toLeft(())

  /** The declarations to write, in the order of [[All]]: a pair as `light-dark(a,b)`, anything else as it is; what the token
    * would refuse is dropped (a stored theme is trusted no further than its validation, so the page never carries a
    * value this object would refuse).
    */
  def sanitized(variables: Map[String, VariableValue]): Vector[(String, String)] =
    All.flatMap: variable =>
      variables.get(variable.name).filter(valueProblem(variable, _).isEmpty).map:
        case VariableValue.Single(text) => variable.name -> text.trim
        case VariableValue.Pair(light, dark) => variable.name -> s"light-dark(${light.trim},${dark.trim})"

  // None for a fill that is not a plain hex colour: only the browser knows what it comes to.
  private def textOn(fill: VariableValue): Option[String] = fill match
    case VariableValue.Single(colour) => textOn(colour)
    case VariableValue.Pair(light, dark) =>
      for
        onLight <- textOn(light)
        onDark <- textOn(dark)
      yield s"light-dark($onLight,$onDark)"

  private def textOn(colour: String): Option[String] =
    BrandColor.parse(colour.trim).toOption.map(ThemeCss.onBrand)

  /** One `:root` block, empty when nothing is set. A phone has no card, so the texts would lie on the page whatever `--sheet`
    * says; a theme that sets its card colour chose its text for it, so there the card colour is drawn under the form too.
    * A theme that sets the button's fill and not its text gets the text that reads on that fill: the default text is
    * chosen for the brand, which the fill no longer is.
    */
  def render(variables: Map[String, VariableValue]): String =
    val own = sanitized(variables)
    val names = own.map(_._1).toSet
    val phoneCard = if names("--sheet") then ThemeCss.PhoneCard else ""
    val buttonText = variables.get("--btn").filter(_ => names("--btn") && !names("--on-btn")).flatMap(textOn).map("--on-btn" -> _)
    val declarations = own ++ buttonText
    if declarations.isEmpty then ""
    else s"/* token overrides */\n:root{${declarations.map((name, value) => s"$name:$value;").mkString}$phoneCard}"
