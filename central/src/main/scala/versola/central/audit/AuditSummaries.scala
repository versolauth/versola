package versola.central.audit

import zio.json.*
import zio.json.ast.Json

import java.time.Instant

/** The summaries of the cells a report is read from, added into one. Auth answers `GET /users/audit-summary` for the rows of its own
  * database, and what happened to a user before a move is in the cell they left, so the summary of the whole is the sum of the parts, field
  * by field, cut to the same bounds each part was cut to. Central reads the fields it adds up and passes none through that it does not.
  *
  * Every field is a count of rows or the first and last time of a kind of row, and a row is in one cell only (nothing is copied between
  * cells), so a sum is exact, with one limit that auth's own bounds put on it: `ips` and `userAgents` are the most used 50 of each cell, so
  * a value that is in the 50 of one cell and below the 50 of the other has the count of the cell where it ranks, which is a lower bound of
  * its real count. `sessions` is a pair of counts of events (sign-ins completed and sessions ended), not a count of distinct sessions, and
  * adds up exactly.
  */
object AuditSummaries:

  /** The bounds auth cuts each list to (`AuditReadRepository.TopLimit` and `FactorLimit`): the same here, so that a merged summary is no
    * longer than one of a single cell. */
  val TopLimit = 50
  val FactorLimit = 100

  case class Window(from: Instant, to: Instant, retentionFrom: Instant) derives JsonCodec
  case class KindCount(kind: String, outcome: String, count: Long) derives JsonCodec
  case class ClientCount(clientId: String, logins: Long, tokens: Long) derives JsonCodec
  case class IpCount(ip: String, firstSeen: Instant, lastSeen: Instant, count: Long, country: Option[String]) derives JsonCodec
  case class UserAgentCount(userAgent: String, firstSeen: Instant, lastSeen: Instant, count: Long) derives JsonCodec
  case class SessionCount(created: Long, ended: Long) derives JsonCodec
  case class CountryCount(country: String, firstSeen: Instant, lastSeen: Instant, count: Long) derives JsonCodec
  case class Factor(kind: String, at: Instant) derives JsonCodec

  /** What auth answers, field for field. */
  case class Summary(
      window: Window,
      byKind: List[KindCount],
      byClient: List[ClientCount],
      ips: List[IpCount],
      userAgents: List[UserAgentCount],
      sessions: SessionCount,
      countries: List[CountryCount],
      factors: List[Factor],
      high: List[ReportedEvent],
  ) derives JsonCodec

  def decode(summary: Json.Obj): Either[String, Summary] = summary.as[Summary]

  /** The sum of `parts`. The window is the widest of theirs, with `retentionFrom` the latest: the history is complete from the instant every
    * part reaches back to. */
  def merge(parts: List[Summary]): Option[Summary] =
    parts match
      case Nil => None
      case single :: Nil => Some(single)
      case _ =>
        val ips = parts.flatMap(_.ips).groupBy(_.ip).toList.map: (ip, entries) =>
          IpCount(
            ip = ip,
            firstSeen = entries.map(_.firstSeen).min,
            lastSeen = entries.map(_.lastSeen).max,
            count = entries.map(_.count).sum,
            country = entries.flatMap(_.country).headOption,
          )
        .sortBy(entry => (-entry.count, entry.ip)).take(TopLimit)
        Some(
          Summary(
            window = Window(
              from = parts.map(_.window.from).min,
              to = parts.map(_.window.to).max,
              retentionFrom = parts.map(_.window.retentionFrom).max,
            ),
            byKind = parts.flatMap(_.byKind).groupBy(entry => (entry.kind, entry.outcome)).toList.map: (key, entries) =>
              KindCount(kind = key._1, outcome = key._2, count = entries.map(_.count).sum)
            .sortBy(entry => (entry.kind, entry.outcome)),
            byClient = parts.flatMap(_.byClient).groupBy(_.clientId).toList.map: (clientId, entries) =>
              ClientCount(clientId = clientId, logins = entries.map(_.logins).sum, tokens = entries.map(_.tokens).sum)
            .sortBy(_.clientId),
            ips = ips,
            userAgents = parts.flatMap(_.userAgents).groupBy(_.userAgent).toList.map: (userAgent, entries) =>
              UserAgentCount(
                userAgent = userAgent,
                firstSeen = entries.map(_.firstSeen).min,
                lastSeen = entries.map(_.lastSeen).max,
                count = entries.map(_.count).sum,
              )
            .sortBy(entry => (-entry.count, entry.userAgent)).take(TopLimit),
            sessions = SessionCount(created = parts.map(_.sessions.created).sum, ended = parts.map(_.sessions.ended).sum),
            countries = countriesOfIps(ips),
            factors =
              parts.flatMap(_.factors).sortBy(factor => (factor.at, factor.kind))(using Ordering[(Instant, String)].reverse).take(FactorLimit),
            high = parts.flatMap(_.high).sortBy(item => (item.event.at, item.event.id.toString))(using Ordering[(Instant, String)].reverse)
              .take(TopLimit),
          ),
        )

  /** The addresses of `ips` grouped by their country, most used first: as auth derives `countries` from its own `ips`. */
  def countriesOfIps(ips: List[IpCount]): List[CountryCount] =
    ips.flatMap(entry => entry.country.map(entry -> _)).groupBy(_._2).toList.map: (country, entries) =>
      CountryCount(
        country = country,
        firstSeen = entries.map(_._1.firstSeen).min,
        lastSeen = entries.map(_._1.lastSeen).max,
        count = entries.map(_._1.count).sum,
      )
    .sortBy(entry => (-entry.count, entry.country))
