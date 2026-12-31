package versola.util.http

/** The one request header between an edge and the cells it routes the issuer's pages to (versolauth/versola#1044).
  *
  * A browser cannot follow a `421 {"error":"moved","cell":...}`, so a cell answers it to the issuer's pages only when the request says an
  * edge in front of it will send the request again to the cell named: the edge adds [[Header]] to the first attempt of a request it may
  * replay, and to no other, and removes any that the client sent. A request without it (no edge in front, or one the edge does not
  * replay) is answered as if the browser had sent no session cookie at all, which is a new sign-in and never an error page.
  *
  * The header is no credential and grants nothing: the answer it asks for is given only to a request that presents the session cookie
  * itself, whoever sent the header. */
object MovedReplay:
  val Header = "X-Versola-Follow-Moved"

  /** The value an edge sends. */
  val Value = "1"
