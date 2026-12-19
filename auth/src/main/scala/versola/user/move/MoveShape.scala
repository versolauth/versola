package versola.user.move

import versola.oauth.client.model.TenantId

import java.time.Instant
import java.util.UUID

/** What this cell knows of its own configuration, as far as the rows of one document name it: the clients (with the scopes each allows)
  * and the tenants. Built by [[UserMoves]] from the synced configuration, and read by [[MoveShape]], the one place that says which
  * rows can still be used. */
final case class MoveKnowledge(clients: Map[String, Set[String]], tenants: Set[String]):
  def knowsTenant(tenant: String): Boolean = tenant == (TenantId.default: String) || tenants.contains(tenant)

  def knowsClient(client: String): Boolean = clients.contains(client)

  /** Whether every scope is one the client allows; false for a client this cell does not know. */
  def allows(client: String, scope: List[String]): Boolean = clients.get(client).exists(allowed => scope.forall(allowed.contains))

/** Which rows of a user travel (versolauth/versola#1051): a row that can no longer be used where it was written does not go,
  * so that a user can always be moved, and a document the target would refuse is never made.
  *
  * One rule serves both sides: the export leaves out what [[unusable]] says, and the arrival refuses a document in which
  * [[unusable]] would leave out anything, so that the two cannot drift apart. */
object MoveShape:
  /** Why a row does not travel. A closed set: `code` is the label of `auth_move_rows_left_out_total` and the key of the count in
    * the audit event `user.moved_out`; `what` is the description of the arrival's refusal for the same rows. */
  enum LeftOut(val code: String, val what: String):
    /** A role of a tenant this cell has no configuration for. */
    case RoleUnknownTenant extends LeftOut("role_unknown_tenant", "role_tenant")

    /** A consent of a client this cell has no configuration for (deleted in central, or not synced yet). */
    case ConsentUnknownClient extends LeftOut("consent_unknown_client", "consent_client")

    /** A refresh token of a client this cell has no configuration for. */
    case TokenUnknownClient extends LeftOut("token_unknown_client", "token_client")

    /** A refresh token with a scope its client no longer allows. */
    case TokenScope extends LeftOut("token_scope", "token_scope")

    /** The oldest refresh tokens, left out because the document was over [[UserMoves.MaxDocumentBytes]]. */
    case TokenOverCap extends LeftOut("token_over_cap", "token_over_cap")

    /** A browser session that a client this cell has no configuration for joined. Left out whole, as a refresh token of such a client is, and
      * not carried with the entry removed: an entry the new cell cannot resolve is a relying party that a logout of the session would not
      * reach, and a session that cannot be ended everywhere it was used is not one to hand over. The user signs in again. */
    case SessionUnknownClient extends LeftOut("session_unknown_client", "session_client")

    /** The sessions closest to expiry, left out because the document was over [[UserMoves.MaxDocumentBytes]] with no refresh token in it. */
    case SessionOverCap extends LeftOut("session_over_cap", "session_over_cap")

    /** Remembered devices, left out because the document was over [[UserMoves.MaxDocumentBytes]]: first those that no session and no
      * refresh token of the document belongs to, then the least recently used of the others. */
    case UserAgentOverCap extends LeftOut("user_agent_over_cap", "user_agent_over_cap")

  /** What keeps a collection of the document from growing without bound, for [[UserMoveDocument]]'s every collection (a spec lists them
    * through the case class, so that a collection added to the document must be given a bound here). */
  enum Bound:
    /** [[shape]] leaves rows out until the document is under the cap, counted as `leftOut`. */
    case Trimmed(leftOut: LeftOut)

    /** Not trimmed: a document that is still over the cap without this collection's rows cannot travel at all ([[shape]] answers `None`),
      * because its size is limited where it is written. `why` says by what. */
    case Limited(why: String)

  /** The bound of each collection of [[UserMoveDocument]], by the name of its field. */
  val Bounds: Map[String, Bound] = Map(
    "passwords" -> Bound.Limited("a password history is kept to the configured number of previous passwords"),
    "passkeys" -> Bound.Limited("a user enrols a few passkeys by hand, each one confirmed with the authenticator"),
    "roles" -> Bound.Limited("one row for each role of a tenant that the user is given by an administrator"),
    "consents" -> Bound.Limited("one row for each client: the primary key is the user and the client"),
    "refreshTokens" -> Bound.Trimmed(LeftOut.TokenOverCap),
    "sessions" -> Bound.Trimmed(LeftOut.SessionOverCap),
    "userAgents" -> Bound.Trimmed(LeftOut.UserAgentOverCap),
    "revocations" -> Bound.Limited("each lives until the token it refuses would have expired, and every one names the user's own key"),
  )

  /** The document that travels, and how many rows of each kind were left out of it (only kinds with rows). */
  final case class Shaped(document: UserMoveDocument, leftOut: Map[LeftOut, Int])

  /** `document` without the rows this cell cannot vouch for: roles of an unknown tenant, consents and refresh tokens of an unknown
    * client, sessions a client it does not know joined, refresh tokens with a scope their client does not allow. A refresh token's family goes whole: a rotated generation
    * is carried so that its replay resolves to the family, and a family cut in two would lose that. A family that is left out
    * for two reasons is counted under the first of the client, then the scope. */
  def unusable(document: UserMoveDocument, knowledge: MoveKnowledge): Shaped =
    val roles = document.roles.partition(role => knowledge.knowsTenant(role.tenantId))
    val consents = document.consents.partition(consent => knowledge.knowsClient(consent.clientId))
    val reasons: Map[String, LeftOut] = document.refreshTokens.groupBy(_.familyId).flatMap: (family, tokens) =>
      val reason =
        if tokens.exists(token => !knowledge.knowsClient(token.clientId)) then Some(LeftOut.TokenUnknownClient)
        else if tokens.exists(token => !knowledge.allows(token.clientId, token.scope)) then Some(LeftOut.TokenScope)
        else None
      reason.map(family -> _)
    val (kept, dropped) = document.refreshTokens.partition(token => !reasons.contains(token.familyId))
    val sessions = document.sessions.partition(_.clients.forall(client => knowledge.knowsClient(client.clientId)))
    val counts = Map(
      LeftOut.RoleUnknownTenant -> roles._2.size,
      LeftOut.ConsentUnknownClient -> consents._2.size,
      LeftOut.SessionUnknownClient -> sessions._2.size,
    ) ++ dropped.groupBy(token => reasons(token.familyId)).view.mapValues(_.size)
    Shaped(
      document.copy(roles = roles._1, consents = consents._1, refreshTokens = kept, sessions = sessions._1),
      counts.filter(_._2 > 0),
    )

  /** What travels: [[unusable]] applied, and then, when the document is over `maxBytes` encoded, rows left out in this order, the fewest
    * that make it fit:
    *
    *   1. the remembered devices that no session of the document and no refresh token's session belongs to, the least recently used first
    *      (a device is recognised at the next sign-in, which a user can do without; one with a session or a token is worth more);
    *   2. the other devices, the least recently used first;
    *   3. the families of refresh tokens whose newest token was issued longest ago (whole families, the oldest first);
    *   4. the sessions closest to expiry (the earlier of the two expiries) go next: a session is cheaper to lose than a token, which an
    *      offline client holds on a device and cannot get again without the user.
    *
    * A device is "used" by the later of its expiry (the cookie slides on a sign-in) and its creation. None when it is over the cap without
    * any device, refresh token and session, which nothing here can fix. */
  def shape(document: UserMoveDocument, knowledge: MoveKnowledge, maxBytes: Int): Option[Shaped] =
    val usable = unusable(document, knowledge)
    def fits(candidate: UserMoveDocument) = UserMoveDocument.encode(candidate).length <= maxBytes
    // The size only falls as rows go, so the fewest to leave out is found by halving.
    def fewest(total: Int)(fitsWithout: Int => Boolean): Int =
      var low = 1 // leaving none out does not fit
      var high = total
      while low < high do
        val middle = (low + high) / 2
        if fitsWithout(middle) then high = middle else low = middle + 1
      low
    if fits(usable.document) then Some(usable)
    else
      val agents = agentsInOrderOfLoss(usable.document)
      def withoutAgents(count: Int): UserMoveDocument =
        val gone = agents.take(count).map(_.id).toSet
        usable.document.copy(userAgents = usable.document.userAgents.filterNot(agent => gone.contains(agent.id)))
      if fits(withoutAgents(agents.size)) then
        val result = withoutAgents(fewest(agents.size)(count => fits(withoutAgents(count))))
        Some(Shaped(result, usable.leftOut + (LeftOut.UserAgentOverCap -> (usable.document.userAgents.size - result.userAgents.size))))
      else
        val base = withoutAgents(agents.size)
        val agentsGone = Option.when(agents.nonEmpty)(LeftOut.UserAgentOverCap -> agents.size)
        val families: List[List[UserMoveDocument.RefreshToken]] = base.refreshTokens
          .groupBy(_.familyId).toList
          .sortBy((family, tokens) => (tokens.map(_.issuedAt).max: Instant, family))
          .map(_._2)
        def withoutFamilies(count: Int): UserMoveDocument =
          val gone = families.take(count).flatten.map(_.id).toSet
          base.copy(refreshTokens = base.refreshTokens.filterNot(token => gone.contains(token.id)))
        if fits(withoutFamilies(families.size)) then
          val result = withoutFamilies(fewest(families.size)(count => fits(withoutFamilies(count))))
          val dropped = base.refreshTokens.size - result.refreshTokens.size
          Some(Shaped(result, usable.leftOut ++ agentsGone + (LeftOut.TokenOverCap -> dropped)))
        else
          val noTokens = withoutFamilies(families.size)
          val sessions = noTokens.sessions.sortBy(session => (earliest(session): Instant, session.publicId))
          def withoutSessions(count: Int): UserMoveDocument =
            val gone = sessions.take(count).map(_.publicId).toSet
            noTokens.copy(sessions = noTokens.sessions.filterNot(session => gone.contains(session.publicId)))
          if sessions.isEmpty || !fits(withoutSessions(sessions.size)) then None
          else
            val result = withoutSessions(fewest(sessions.size)(count => fits(withoutSessions(count))))
            val tokens = base.refreshTokens.size
            val left = usable.leftOut ++ agentsGone ++ Option.when(tokens > 0)(LeftOut.TokenOverCap -> tokens) +
              (LeftOut.SessionOverCap -> (usable.document.sessions.size - result.sessions.size))
            Some(Shaped(result, left))

  /** The remembered devices of the document in the order they are given up: those no session of the document belongs to first, and in
    * each group the least recently used first (then by id, so that the order does not depend on how the rows came). */
  private def agentsInOrderOfLoss(document: UserMoveDocument): List[UserMoveDocument.UserAgent] =
    // A refresh token is bound to a session, so a device that carries a token carries a session as well, unless that session ended while
    // the token lives: its device is then not known from the document.
    val inUse: Set[UUID] = document.sessions.map(_.userAgentId).toSet
    def used(agent: UserMoveDocument.UserAgent): Instant = if agent.expiresAt.isAfter(agent.createdAt) then agent.expiresAt else agent.createdAt
    val (kept, spare) = document.userAgents.partition(agent => inUse.contains(agent.id))
    def order(agents: List[UserMoveDocument.UserAgent]) = agents.sortBy(agent => (used(agent): Instant, agent.id.toString))
    order(spare) ++ order(kept)

  /** The sooner of a session's two expiries: when it stops being usable if nothing slides it. */
  private def earliest(session: UserMoveDocument.Session): Instant =
    session.idleExpiresAt.filter(_.isBefore(session.expiresAt)).getOrElse(session.expiresAt)
