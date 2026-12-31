package versola.oauth.challenge.passkey

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.pg.SqlArrayCodec
import versola.auth.model.{AuthenticatorTransport, CredentialDeviceType, CredentialId, PasskeyName, PasskeyRecord}
import versola.user.model.UserId
import versola.user.move.{DepartureRefusal, UserWriteFence}
import versola.util.postgres.{BasicCodecs, Step}
import zio.{IO, Task, ZLayer}

import java.time.Instant
import java.util.UUID

class PostgresPasskeyRepository(xa: TransactorZIO) extends PasskeyRepository, BasicCodecs:

  given DbCodec[CredentialId] = DbCodec.ByteArrayCodec.biMap(CredentialId(_), identity[Array[Byte]])
  given DbCodec[UserId] = DbCodec.UUIDCodec.biMap(UserId(_), identity[UUID])
  given DbCodec[Instant] = DbCodec.InstantCodec
  given DbCodec[CredentialDeviceType] = DbCodec.StringCodec.biMap(CredentialDeviceType.valueOf, _.toString)
  given DbCodec[AuthenticatorTransport] = DbCodec.StringCodec.biMap(AuthenticatorTransport.valueOf, _.toString)
  given DbCodec[PasskeyName] = DbCodec.StringCodec.biMap(PasskeyName(_), identity[String])

  given SqlArrayCodec[AuthenticatorTransport] = new SqlArrayCodec[AuthenticatorTransport]:
    val jdbcTypeName: String = "text"
    def readArray(array: Object): Array[AuthenticatorTransport] =
      array.asInstanceOf[Array[String]].map(AuthenticatorTransport.valueOf)
    def toArrayObj(entity: AuthenticatorTransport): Object = entity.toString

  given DbCodec[PasskeyRecord] = DbCodec.derived[PasskeyRecord]

  override def insert(record: PasskeyRecord): IO[Throwable | DepartureRefusal, Unit] =
    // The write travels with the fence in one message ([[UserWriteFence.transactWith]]); a duplicate credential still fails as the insert's own error.
    val insert = Step.update(sql"""
        INSERT INTO passkeys (
          id, user_id, public_key, signature_counter, device_type,
          backed_up, backup_eligible, transports, attestation_object, client_data_json,
          aaguid, name, last_used_at, created_at, updated_at
        ) VALUES (
          ${record.id}, ${record.userId}, ${record.publicKey},
          ${record.signatureCounter}, ${record.deviceType}, ${record.backedUp}, ${record.backupEligible},
          ${record.transports}, ${record.attestationObject}, ${record.clientDataJson},
          ${record.aaguid}, ${record.name}, ${record.lastUsedAt}, ${record.createdAt}, ${record.updatedAt}
        )
      """)
    UserWriteFence.transactWith(xa, "insert-passkey")(record.userId)(insert)(_ => ()).unit

  override def findByCredentialIdAndUser(id: CredentialId, userId: UserId): Task[Option[PasskeyRecord]] =
    xa.connectMeasured("find-passkey-by-credential-and-user"):
      sql"""SELECT id, user_id, public_key, signature_counter, device_type,
              backed_up, backup_eligible, transports, attestation_object, client_data_json,
              aaguid, name, last_used_at, created_at, updated_at
            FROM passkeys WHERE id = $id AND user_id = $userId"""
        .query[PasskeyRecord]
        .run()
        .headOption

  override def findByCredentialId(id: CredentialId): Task[Vector[PasskeyRecord]] =
    xa.connectMeasured("find-passkey-by-credential"):
      sql"""SELECT id, user_id, public_key, signature_counter, device_type,
              backed_up, backup_eligible, transports, attestation_object, client_data_json,
              aaguid, name, last_used_at, created_at, updated_at
            FROM passkeys WHERE id = $id"""
        .query[PasskeyRecord]
        .run()

  override def listByUser(userId: UserId): Task[Vector[PasskeyRecord]] =
    xa.connectMeasured("list-passkeys-by-user"):
      sql"""SELECT id, user_id, public_key, signature_counter, device_type,
              backed_up, backup_eligible, transports, attestation_object, client_data_json,
              aaguid, name, last_used_at, created_at, updated_at
            FROM passkeys WHERE user_id = $userId ORDER BY created_at"""
        .query[PasskeyRecord]
        .run()

  override def updateUsage(id: CredentialId, userId: UserId, signatureCounter: Long, lastUsedAt: Instant): IO[Throwable | DepartureRefusal, Boolean] =
    val update = Step.update(sql"""
      UPDATE passkeys
      SET signature_counter = $signatureCounter, last_used_at = $lastUsedAt, updated_at = $lastUsedAt
      WHERE id = $id AND user_id = $userId AND (signature_counter < $signatureCounter OR ($signatureCounter = 0 AND signature_counter = 0))
    """)
    UserWriteFence.transactWith(xa, "update-passkey-usage")(userId)(update)(_(update) > 0)

  override def rename(id: CredentialId, userId: UserId, name: Option[PasskeyName]): IO[Throwable | DepartureRefusal, Unit] =
    val update = Step.update(sql"""
        UPDATE passkeys
        SET name = $name
        WHERE id = $id AND user_id = $userId
      """)
    UserWriteFence.transactWith(xa, "rename-passkey")(userId)(update)(_ => ()).unit

  override def deleteByUser(id: CredentialId, userId: UserId): IO[Throwable | DepartureRefusal, Unit] =
    val delete = Step.update(sql"DELETE FROM passkeys WHERE id = $id AND user_id = $userId")
    UserWriteFence.transactWith(xa, "delete-passkey-by-user")(userId)(delete)(_ => ()).unit

object PostgresPasskeyRepository:
  def live: ZLayer[TransactorZIO, Throwable, PasskeyRepository] =
    ZLayer.fromFunction(PostgresPasskeyRepository(_))
