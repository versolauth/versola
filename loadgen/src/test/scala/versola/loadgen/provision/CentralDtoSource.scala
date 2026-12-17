package versola.loadgen.provision

import versola.loadgen.config.SourceTree
import zio.Task

/** The members of central's request DTOs, read from their source: loadgen does not depend on
  * central, and [[FakeCentral]]'s member tables are copies of what these declare.
  *
  * A member is mandatory when its type is not an `Option` and it has no default, which is what
  * zio-json's derived decoder refuses a body without. Only the plain `case class Name(...)`
  * declarations of the two DTO files are understood; a class whose wire form is hand-written is
  * named by the caller, so the guard says so rather than guessing.
  */
object CentralDtoSource:

  case class Member(name: String, mandatory: Boolean)

  private val files = List(
    "central/src/main/scala/versola/central/configuration/dto.scala",
    "central/src/main/scala/versola/central/configuration/clients/TypedClientRequests.scala",
  )

  def members(className: String): Task[List[Member]] =
    zio.ZIO
      .foreach(files)(SourceTree.read)
      .map: sources =>
        sources.iterator.flatMap(source => declaration(withoutComments(source), className)).nextOption() match
          case Some(parameters) => parameters.map(member)
          case None => throw IllegalStateException(s"case class $className not found in $files")

  def mandatory(className: String): Task[Set[String]] =
    members(className).map(_.filter(_.mandatory).map(_.name).toSet)

  def all(className: String): Task[Set[String]] =
    members(className).map(_.map(_.name).toSet)

  private def withoutComments(source: String): String =
    source.replaceAll("(?s)/\\*.*?\\*/", "").replaceAll("(?m)//.*$", "")

  /** The top-level comma-separated parameters of `case class Name(...)`. */
  private def declaration(source: String, className: String): Option[List[String]] =
    val start = source.indexOf(s"case class $className(") match
      case -1 => None
      case at => Some(at + s"case class $className(".length)
    start.map: from =>
      val parameters = List.newBuilder[String]
      val current = StringBuilder()
      var depth = 1
      var index = from
      while depth > 0 do
        val char = source.charAt(index)
        if "([{".contains(char) then depth += 1
        if ")]}".contains(char) then depth -= 1
        if depth == 0 then ()
        else if char == ',' && depth == 1 then
          parameters += current.result()
          current.clear()
        else current.append(char)
        index += 1
      parameters += current.result()
      parameters.result().map(_.trim).filter(_.nonEmpty)

  private val parameter = "(?s)^(?:@\\w+(?:\\([^)]*\\))?\\s*)*(\\w+)\\s*:\\s*(.*?)(?:\\s*=\\s*(.*))?$".r

  private def member(text: String): Member =
    text match
      case parameter(name, tpe, default) =>
        Member(name, mandatory = !tpe.trim.startsWith("Option[") && default == null)
      case other => throw IllegalStateException(s"cannot read the parameter '$other'")
