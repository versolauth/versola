package versola.util

import zio.schema.Schema

import java.util.Locale

type Email = Email.Type

object Email:
  opaque type Type <: String = String

  inline def apply(string: String): Email = string

  /** Keeps the first and last character of a local part longer than two characters,
    * replacing everything else with a fixed-width bullet mask while preserving the domain.
  */
  def mask(value: Email): String =
    value.split("@", 2) match
      case Array(local, domain) if local.length > 2 =>
        s"${local.head}•••${local.last}@$domain"
      case Array(_, domain) =>
        s"•••@$domain"
      case _ =>
        "•••"

  /** Validates the input and returns it in lower case, the only form a user's address is stored, compared, counted or hashed
    * in: `A@x.com` and `a@x.com` are one address and one user. The domain is not case-sensitive (RFC 5321 §2.4), and no mail
    * service of note tells mailboxes apart by the case of the local part. */
  def from(string: String): Either[String, Email] = verbatim(string).map(valid => valid.toLowerCase(Locale.ROOT))

  /** Validates the input and keeps it as written: for an address that is not a user's, such as the sender of the service's mail. */
  def verbatim(string: String): Either[String, Email] =
    if isValidEmail(string) then Right(string)
    else Left(s"$string is invalid email")

  private def isValidEmail(email: String): Boolean =
    val emailRegex = """^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$""".r
    emailRegex.matches(email)

  given Schema[Type] = Schema.primitive[String].transformOrFail(from, Right(_))
