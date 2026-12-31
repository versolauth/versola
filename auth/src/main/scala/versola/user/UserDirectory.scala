package versola.user

import versola.oauth.AuthMetrics
import versola.oauth.client.CentralSyncTokenService
import versola.oauth.session.model.SupersededSession
import versola.user.model.{Login, UserId}
import versola.util.{CoreConfig, Email, Phone, RoutingKey}
import zio.http.{Body, Header, MediaType, Request, Response, Status}
import zio.json.*
import zio.{Task, ZIO, ZLayer}

import scala.util.control.NoStackTrace

/** The directory of the partition (versolauth/versola#1041): which user an identifier belongs to and which cell holds
  * that user. Each cell has its own database, so the uniqueness of a phone or an email across cells is decided there
  * and not by an index here.
  *
  * A trait in front of where the directory is: today central's API, behind which it is two tables of central's
  * database.
  */
trait UserDirectory:
  /** Claims a credential that was just proven (a confirmed code) for the user this cell is about to create, and
    * answers who holds it: a new id and this cell when nobody did, the owner and the owner's cell otherwise. A claim is
    * permanent and repeating it answers the same, so a registration that stopped after the claim is finished by the
    * next one.
    */
  def claim(credential: Either[Email, Phone]): Task[UserDirectory.Claim]

  /** The cell a sign-in by this address is to be sent to, when this cell does not hold it (versolauth/versola#1046,
    * versolauth/versola#1052): the cell of the user who holds it, and for an address nobody holds the cell central's
    * keyed hash picks, so that the answer does not say whether the address is registered. `None` only where there is no
    * cell to send it to. */
  def homeOfAddress(credential: Either[Email, Phone]): Task[Option[RoutingKey.CellId]]

  /** The cell a sign-in by this login is to be sent to, when this cell does not hold the login
    * (versolauth/versola#1048). Central answers a cell for a login nobody holds as well, so that sending a sign-in on
    * does not say that the login exists; `None` only where there is no cell to send it to. */
  def homeOfLogin(login: Login): Task[Option[RoutingKey.CellId]]

  /** The cell that holds a user this cell does not, as a passkey names it; `None` when no cell does. */
  def homeOfUser(userId: UserId): Task[Option[RoutingKey.CellId]]

  /** Has the session a sign-in handed to this cell replaced ended in the cell that holds it (versolauth/versola#1048):
    * central passes it on to the cell of the session's user, which ends it as a logout does. A session that is gone
    * already is not a failure. */
  def sessionSuperseded(session: SupersededSession): Task[Unit]

object UserDirectory:
  /** Central refuses the claim because this cell does not take users (closed, draining or of weight 0) and nobody holds the
    * address: `cell` is the cell that does take it (`409 cell_not_taking`). The registration is made there. */
  final case class CellNotTaking(cell: RoutingKey.CellId) extends RuntimeException(s"this cell does not take users; cell '$cell' does")

  /** The same refusal when no cell takes users (`409 no_cell_takes_users`). */
  case object NoCellTakesUsers extends RuntimeException("no cell takes users")

  /** A call to central's directory did not answer within `directory-timeout`: as a directory that cannot be reached, which the step is refused
    * for, with the closed error code `directory_timeout`. */
  case object Timeout extends RuntimeException("central did not answer the directory in time") with NoStackTrace

  /** Central answered with a status that is no answer to what was asked (not a success, and not one of the refusals that are): the directory is
    * not usable now. */
  private[user] final case class UnexpectedStatus(description: String) extends RuntimeException(description)

  /** Central answered what this build cannot read. */
  private[user] final case class InvalidAnswer(description: String, cause: Option[Throwable])
    extends RuntimeException(description, cause.orNull)

  /** Why a call to the directory is unavailable: the label of `auth_directory_unavailable_total`, a closed set. */
  enum Unavailable(val reason: String):
    case TimedOut extends Unavailable("timeout")
    case Unreachable extends Unavailable("unreachable")
    case Refused extends Unavailable("refused")
    case InvalidAnswered extends Unavailable("invalid_answer")

  object Unavailable:
    /** What a failure of a call to the directory is, or none when it is an answer (a cell that takes the address, or none that does) and not
      * an unavailable directory. */
    def of(failure: Throwable): Option[Unavailable] =
      failure match
        case Timeout => Some(TimedOut)
        case _: CellNotTaking | NoCellTakesUsers => None
        case _: UnexpectedStatus => Some(Refused)
        case _: InvalidAnswer => Some(InvalidAnswered)
        case _ => Some(Unreachable)

  /** @param cell the cell that holds the user; `None` on an installation with no cell.
    * @param created `true` when this claim took the credential for a new user, `false` when it was held already, by anyone. */
  final case class Claim(userId: UserId, cell: Option[RoutingKey.CellId], created: Boolean)

  /** What central is asked: the credential, and the cell that asks. */
  private[user] case class ClaimRequest(email: Option[Email], phone: Option[Phone], cell: Option[String]) derives JsonCodec

  /** The body of the `409` that refuses a claim. */
  private[user] case class ClaimRefusal(error: String, cell: Option[String]) derives JsonCodec

  private[user] case class ClaimResponse(userId: UserId, cell: Option[String], created: Boolean) derives JsonCodec

  private[user] case class HomeRequest(
      login: Option[Login],
      userId: Option[UserId],
      email: Option[Email],
      phone: Option[Phone],
  ) derives JsonCodec

  private[user] case class HomeResponse(cell: String) derives JsonCodec

  val live: ZLayer[CoreConfig & CentralSyncTokenService, Throwable, UserDirectory] =
    ZLayer.fromZIO:
      for
        config <- ZIO.service[CoreConfig]
        tokens <- ZIO.service[CentralSyncTokenService]
        _ <- ZIO.foreachDiscard(config.directoryTimeoutProblem)(reason => ZIO.fail(IllegalArgumentException(reason)))
      yield Impl(config, tokens)

  class Impl(
      config: CoreConfig,
      centralSyncTokenService: CentralSyncTokenService,
  ) extends UserDirectory:
    private val RegistrationsUrl = config.central.url / "users" / "registrations"

    private val HomeUrl = config.central.url / "users" / "home"

    private val SupersededUrl = config.central.url / "users" / "sessions" / "superseded"

    /** The call, with the deadline every call to the directory has: a call that does not answer in time is [[Timeout]], and what it held is
      * released. Time is the ZIO clock's. */
    private def within[A](call: Task[A]): Task[A] =
      call.timeoutFail(Timeout)(config.directoryTimeoutOrDefault).tapError: failure =>
        // Here, where every call to the directory ends, and not in what the step does with the failure: the count is of the directory not
        // answering, whichever step asked.
        ZIO.foreachDiscard(Unavailable.of(failure))(why => AuthMetrics.directoryUnavailable(why.reason))

    override def sessionSuperseded(session: SupersededSession): Task[Unit] =
      within:
        ZIO.scoped:
          centralSyncTokenService.syncRequest(
            Request
              .post(SupersededUrl, Body.fromString(session.toJson))
              .addHeader(Header.ContentType(MediaType.application.json)),
          ).flatMap: response =>
            ZIO.fail(UnexpectedStatus(s"Ending a superseded session failed with ${response.status}"))
              .unless(response.status.isSuccess || response.status == Status.NotFound)
              .unit

    override def homeOfLogin(login: Login): Task[Option[RoutingKey.CellId]] =
      home(HomeRequest(login = Some(login), userId = None, email = None, phone = None))

    override def homeOfUser(userId: UserId): Task[Option[RoutingKey.CellId]] =
      home(HomeRequest(login = None, userId = Some(userId), email = None, phone = None))

    override def homeOfAddress(credential: Either[Email, Phone]): Task[Option[RoutingKey.CellId]] =
      home(HomeRequest(login = None, userId = None, email = credential.left.toOption, phone = credential.toOption))

    private def home(request: HomeRequest): Task[Option[RoutingKey.CellId]] =
      within:
        ZIO.scoped:
          for
            response <- centralSyncTokenService.syncRequest(
              Request
                .post(HomeUrl, Body.fromString(request.toJson))
                .addHeader(Header.ContentType(MediaType.application.json)),
            )
            found <-
              if response.status == Status.NotFound then ZIO.none
              else if !response.status.isSuccess then ZIO.fail(UnexpectedStatus(s"Asking for a home cell failed with ${response.status}"))
              else
                answer[HomeResponse](response).flatMap: answered =>
                  ZIO.fromEither(RoutingKey.CellId.parse(answered.cell))
                    .mapBoth(reason => InvalidAnswer(s"central answered an invalid cell: $reason", None), Some(_))
          yield found

    /** A cell id central answers and this build cannot read is a failure, not "no cell": the user would be created
      * here although it is held elsewhere. */
    private def read(claim: ClaimResponse): Task[Claim] =
      ZIO.foreach(claim.cell)(id =>
        ZIO.fromEither(RoutingKey.CellId.parse(id)).mapError(reason => InvalidAnswer(s"central answered an invalid cell: $reason", None)),
      )
        .map(cell => Claim(userId = claim.userId, cell = cell, created = claim.created))

    override def claim(credential: Either[Email, Phone]): Task[Claim] =
      val request = ClaimRequest(email = credential.left.toOption, phone = credential.toOption, cell = config.cellId.map(identity[String]))
      within:
        ZIO.scoped:
          for
            response <- centralSyncTokenService.syncRequest(
              Request
                .post(RegistrationsUrl, Body.fromString(request.toJson))
                .addHeader(Header.ContentType(MediaType.application.json)),
            )
            _ <- refused(response).when(response.status == Status.Conflict)
            _ <- ZIO.unless(response.status.isSuccess):
              ZIO.fail(UnexpectedStatus(s"Claiming registration failed with ${response.status}"))
            claim <- answer[ClaimResponse](response).flatMap(read)
          yield claim

    /** The body of an answer, or an [[InvalidAnswer]]. */
    private def answer[A: JsonCodec](response: Response): Task[A] =
      response.body.asJsonFromCodec[A].mapError(failure => InvalidAnswer("central answered what this build cannot read", Some(failure)))

    /** What a `409` says: the cell that takes the address, or that none does. Any other `409` (the identifiers belong to more than
      * one user) is a failure like any other. */
    private def refused(response: Response): Task[Unit] =
      response.body.asJsonFromCodec[ClaimRefusal].option.flatMap:
        case Some(ClaimRefusal("cell_not_taking", Some(cell))) =>
          ZIO.fromEither(RoutingKey.CellId.parse(cell))
            .mapBoth(reason => InvalidAnswer(s"central answered an invalid cell: $reason", None), CellNotTaking(_))
            .flatMap(ZIO.fail(_))
        case Some(ClaimRefusal("no_cell_takes_users", _)) => ZIO.fail(NoCellTakesUsers)
        case _ => ZIO.unit
