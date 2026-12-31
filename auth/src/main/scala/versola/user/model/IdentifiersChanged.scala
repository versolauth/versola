package versola.user.model

/** Which identifiers of an account a write changed, as the write itself saw them: what the row held before it against what it
  * holds after. A write that was ignored (it arrived behind a newer one) changed none. Names only, never the values.
  */
final case class IdentifiersChanged(email: Boolean, phone: Boolean, login: Boolean):
  def names: List[String] =
    List("email" -> email, "phone" -> phone, "login" -> login).collect { case (name, true) => name }

object IdentifiersChanged:
  val none: IdentifiersChanged = IdentifiersChanged(email = false, phone = false, login = false)
