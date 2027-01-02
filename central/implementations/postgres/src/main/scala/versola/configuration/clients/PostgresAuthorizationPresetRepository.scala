package versola.configuration.clients

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.pg.json.JsonBDbCodec
import versola.PostgresErrors
import versola.central.configuration.clients.{AuthorizationPreset, AuthorizationPresetRepository, ClientId, PresetId, ResponseType}
import versola.central.configuration.scopes.ScopeToken
import versola.central.configuration.tenants.TenantId
import versola.util.RedirectUri
import versola.util.postgres.{BasicCodecs, Fragments, Pipeline, Step}
import zio.json.{JsonCodec, JsonDecoder, JsonEncoder}
import zio.{Task, ZLayer}

class PostgresAuthorizationPresetRepository(
    xa: TransactorZIO,
) extends AuthorizationPresetRepository, BasicCodecs:

  given DbCodec[PresetId] = DbCodec.StringCodec.biMap(PresetId(_), identity[String])
  given DbCodec[ClientId] = DbCodec.StringCodec.biMap(ClientId(_), identity[String])
  given DbCodec[TenantId] = DbCodec.StringCodec.biMap(TenantId(_), identity[String])
  given DbCodec[ScopeToken] = DbCodec.StringCodec.biMap(ScopeToken(_), identity[String])
  given DbCodec[RedirectUri] = DbCodec.StringCodec.biMap(RedirectUri(_), identity[String])
  given DbCodec[ResponseType] = DbCodec.StringCodec.biMap(
    s => ResponseType.fromString(s).getOrElse(throw new IllegalArgumentException(s"Invalid response_type: $s")),
    _.asString,
  )

  given JsonEncoder[Map[String, List[String]]] = JsonEncoder.map
  given JsonDecoder[Map[String, List[String]]] = JsonDecoder.map
  given customParamsCodec: DbCodec[Map[String, List[String]]] = jsonBCodec[Map[String, List[String]]]

  given DbCodec[AuthorizationPreset] = DbCodec.derived

  override def find(id: PresetId): Task[Option[AuthorizationPreset]] =
    xa.connectMeasured("find-preset"):
      sql"""
        SELECT id, client_id, description, redirect_uri, post_login_redirect_uri, post_logout_redirect_uri, scope, response_type, ui_locales, custom_parameters, cookie_domain, cookie_path
        FROM authorization_presets
        WHERE id = $id
      """
        .query[AuthorizationPreset].run().headOption

  override def replace(clientId: ClientId, presets: Seq[AuthorizationPreset]): Task[Unit] =
    xa.repeatableRead.transactMeasured("replace-presets"):
      // The delete and the rows are one message ([[Pipeline]]); the rows are written by statements of `PresetRows` rows each, a bound that keeps a statement
      // well inside the parameters one may carry (12 for a row). A repeated id fails the insert with a unique violation, as it did when the rows went one by one.
      val delete = Step.update(sql"""DELETE FROM authorization_presets WHERE client_id = $clientId""")
      val inserts = presets.grouped(PostgresAuthorizationPresetRepository.PresetRows).toList.map: group =>
        Step.update(sql"""
          INSERT INTO authorization_presets (
            id, client_id, description, redirect_uri, post_login_redirect_uri, post_logout_redirect_uri, scope, response_type, ui_locales, custom_parameters, cookie_domain, cookie_path
          )
          VALUES ${Fragments.joined(
            group.map: preset =>
              sql"""(
                ${preset.id}, ${preset.clientId}, ${preset.description},
                ${preset.redirectUri}, ${preset.postLoginRedirectUri}, ${preset.postLogoutRedirectUri}, ${preset.scope}, ${preset.responseType}, ${preset.uiLocales}::text[], ${preset.customParameters}::jsonb,
                ${preset.cookieDomain}, ${preset.cookiePath}
              )""",
            sql", ",
          )}
        """)
      Pipeline.run(delete :: inserts)
    .unit
      .mapError {
        case e if PostgresErrors.isUniqueViolation(e) =>
          versola.central.configuration.clients.PresetValidationError.DuplicatePresetId
        case e => e
      }

  override def getAll: Task[Vector[AuthorizationPreset]] =
    xa.connectMeasured("get-all-presets"):
      sql"""
        SELECT id, client_id, description, redirect_uri, post_login_redirect_uri, post_logout_redirect_uri, scope, response_type, ui_locales, custom_parameters, cookie_domain, cookie_path
        FROM authorization_presets
        ORDER BY client_id, id
      """
        .query[AuthorizationPreset].run()

object PostgresAuthorizationPresetRepository:
  /** The rows of one insert: 12 parameters each, so 1000 rows are well within the 65535 a message may carry. */
  private val PresetRows = 1000

  def live: ZLayer[TransactorZIO, Throwable, AuthorizationPresetRepository] =
    ZLayer.fromFunction(PostgresAuthorizationPresetRepository(_))
