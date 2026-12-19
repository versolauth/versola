package versola.central.configuration.topology

import versola.central.configuration.edges.EdgeSigningKey
import zio.json.ast.Json

/** What the public keys of one cell may not have in common with those of the others (#1050). Central decides who calls by the key that verifies the token, so a
  * key (or a `kid`) two cells hold would make one of them pass for the other. It is one function so that the check the service makes first and the check
  * the repository makes again, under its lock, in the transaction that writes the cell, are the same rule.
  */
object CellKeys:
  private def kidOf(key: Json.Obj): Option[String] = key.fields.collectFirst { case ("kid", Json.Str(kid)) => kid }

  /** Why `cell`'s keys clash with a key of one of `others` (every cell but this one), none when they do not. A key that is no key has no thumbprint
    * and is not compared (the service refuses it before). */
  def clash(cell: CellRecord, others: Vector[CellRecord]): Option[String] =
    val prints = cell.publicKeys.flatMap(EdgeSigningKey.thumbprint)
    val kids = cell.publicKeys.flatMap(kidOf)
    others.collectFirst {
      case other if other.publicKeys.flatMap(EdgeSigningKey.thumbprint).exists(prints.contains) =>
        s"a key of publicKeys is registered for cell '${other.id}'"
    }.orElse:
      others.collectFirst {
        case other if other.publicKeys.flatMap(kidOf).exists(kids.contains) => s"a kid of publicKeys is used by a key of cell '${other.id}'"
      }
