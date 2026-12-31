package versola.user.move

import versola.util.postgres.{NotificationEvent, PostgresConfig, PostgresNotificationListener}
import zio.stream.Stream
import zio.{Scope, ZLayer}

/** The departures' [[DepartureNotifications]] over `LISTEN`, on the connection of its own that [[PostgresNotificationListener]] keeps (which
  * needs `postgres.notifications-url` behind a transaction-mode pooler, as the revocation list does). */
class PostgresDepartureNotifications(listener: PostgresNotificationListener) extends DepartureNotifications:
  override def notifications: Stream[Throwable, DepartureEvent] =
    listener.notifications.map:
      case NotificationEvent.Resubscribed => DepartureEvent.Resubscribed
      case NotificationEvent.Dropped => DepartureEvent.Overflowed
      case NotificationEvent.Received(notification) =>
        PostgresUserDepartureRepository.parseNotification(notification.getParameter).getOrElse(DepartureEvent.Changed)

object PostgresDepartureNotifications:
  def live: ZLayer[PostgresConfig & Scope, Throwable, DepartureNotifications] =
    ZLayer:
      PostgresNotificationListener.make(List(PostgresUserDepartureRepository.Channel)).map(PostgresDepartureNotifications(_))
