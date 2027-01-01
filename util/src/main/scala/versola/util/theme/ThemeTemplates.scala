package versola.util.theme

import versola.util.ClasspathResource
import zio.json.JsonCodec
import zio.schema.{Schema, derived}

/** A ready-made look: a stylesheet that is copied into a theme's own CSS and is edited there like any other. A theme made
  * from it has no tokens and keeps no link to the template, so a change of the template reaches new themes only.
  */
case class ThemeTemplate(
    id: String,
    title: Map[String, String],
    css: String,
) derives JsonCodec, Schema

object ThemeTemplates:
  /** The look a new installation starts with. */
  val DefaultId = "cosmos"

  private def template(id: String, en: String, ru: String): ThemeTemplate =
    ThemeTemplate(id = id, title = Map("en" -> en, "ru" -> ru), css = ClasspathResource.text(s"versola/themes/$id.css").trim)

  /** Read once; a build without a file fails loudly. */
  lazy val all: Vector[ThemeTemplate] = Vector(
    template(DefaultId, "Cosmos", "Космос"),
    template("marble", "Marble", "Мрамор"),
    template("gold", "Gold", "Золото"),
    template("sapphire", "Sapphire", "Сапфир"),
    template("silk", "Silk", "Шелк"),
    template("titanium", "Titanium", "Титан"),
    template("emerald", "Emerald", "Изумруд"),
  )

  def find(id: String): Option[ThemeTemplate] = all.find(_.id == id)
