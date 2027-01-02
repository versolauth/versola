package versola.configuration.resources

import com.augustnagro.magnum.*
import com.augustnagro.magnum.magzio.TransactorZIO
import com.augustnagro.magnum.pg.PgCodec
import com.augustnagro.magnum.pg.json.JsonBDbCodec
import versola.PostgresErrors
import versola.central.configuration.clients.ClientId
import versola.central.configuration.partners.PartnerId
import versola.central.configuration.resources.{
  AudienceRateLimit,
  ResourceConflict,
  ResourceEndpointId,
  ResourceEndpointRecord,
  ResourceId,
  ResourceRecord,
  ResourceRepository,
}
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.{PatchAudience, ResourceUri}
import versola.util.Secret
import versola.util.postgres.BasicCodecs
import zio.json.JsonCodec
import zio.{IO, Task, ZLayer}

class PostgresResourceRepository(xa: TransactorZIO) extends ResourceRepository, BasicCodecs:
  given DbCodec[ResourceId] = DbCodec.StringCodec.biMap(ResourceId(_), identity[String])
  given DbCodec[ResourceUri] = DbCodec.StringCodec.biMap(ResourceUri(_), identity[String])
  given DbCodec[TenantId] = DbCodec.StringCodec.biMap(TenantId(_), identity[String])
  given DbCodec[ClientId] = DbCodec.StringCodec.biMap(ClientId(_), identity[String])
  given DbCodec[PartnerId] = DbCodec.StringCodec.biMap(PartnerId(_), identity[String])
  given DbCodec[List[ClientId]] =
    PgCodec.SeqCodec[String].biMap(_.map(ClientId(_)).toList, _.map(identity[String]))

  given JsonBDbCodec[ResourceEndpointRecord] =
    given JsonCodec[ResourceEndpointRecord] = JsonCodec.derived
    jsonBCodec

  given JsonBDbCodec[List[AudienceRateLimit]] = jsonBCodec

  given DbCodec[ResourceRecord] = DbCodec.derived

  private def findResourceQuery(resourceId: ResourceId) =
    sql"""
      SELECT tenant_id, resource_id, resource, audience, endpoints, secret, previous_secret, audience_rate_limits, partner_id FROM resources
      WHERE resource_id = $resourceId
    """.query[ResourceRecord]

  override def getAll: Task[Vector[ResourceRecord]] =
    xa.connectMeasured("get-all-resources"):
      sql"""
        SELECT tenant_id, resource_id, resource, audience, endpoints, secret, previous_secret, audience_rate_limits, partner_id FROM resources
      """.query[ResourceRecord].run()

  override def findResource(
      resourceId: ResourceId,
  ): Task[Option[ResourceRecord]] =
    xa.connectMeasured("find-resource"):
      findResourceQuery(resourceId).run().headOption

  override def createResource(
      tenantId: TenantId,
      resourceId: ResourceId,
      resource: ResourceUri,
      audience: List[ClientId],
      endpoints: Vector[ResourceEndpointRecord],
      secret: Option[Array[Byte]],
      partnerId: Option[PartnerId],
      audienceRateLimits: List[AudienceRateLimit],
  ): IO[ResourceConflict | Throwable, Unit] =
    xa.transactMeasured("create-resource"):
      // One statement: the limits are a column of the insert when there are any, and are otherwise left to the column's default, as they were by the
      // update that followed the insert.
      val limitsColumn = if audienceRateLimits.nonEmpty then sql", audience_rate_limits" else sql""
      val limitsValue = if audienceRateLimits.nonEmpty then sql", $audienceRateLimits::jsonb" else sql""
      sql"""
        INSERT INTO resources (resource_id, tenant_id, resource, audience, endpoints, secret, partner_id$limitsColumn)
        VALUES ($resourceId, $tenantId, $resource, $audience, $endpoints, ${secret.map(Secret(_))}, $partnerId$limitsValue)
      """.update.run()
    .unit
      .mapError(asConflict(resourceId))

  override def updateResource(
      resourceId: ResourceId,
      resourcePatch: Option[ResourceUri],
      audiencePatch: PatchAudience,
      addEndpoints: Vector[ResourceEndpointRecord],
      deleteEndpoints: Set[ResourceEndpointId],
  ): IO[ResourceConflict | Throwable, Unit] =
    xa.transactMeasured("update-resource"):
      // Lock the row (READ_COMMITTED + FOR UPDATE) to prevent lost updates from concurrent writers.
      sql"""
        SELECT tenant_id, resource_id, resource, audience, endpoints, secret, previous_secret, audience_rate_limits, partner_id FROM resources
        WHERE resource_id = $resourceId
        FOR UPDATE
      """.query[ResourceRecord].run().headOption match
        case None => ()
        case Some(resource) =>
          val endpointsToRemove = deleteEndpoints ++ addEndpoints.map(_.id)
          val newEndpoints = resource.endpoints
            .filterNot(endpoint => endpointsToRemove.contains(endpoint.id))
            .appendedAll(addEndpoints)

          sql"""
            UPDATE resources
            SET
              resource = ${resourcePatch.getOrElse(resource.resource)},
              audience = ${audiencePatch.patch(resource.audience)},
              endpoints = $newEndpoints::jsonb[]
            WHERE resource_id = $resourceId
          """.update.run()
    .unit
      .mapError(asConflict(resourceId))

  /** The unique indexes of `resources` are the primary key and `(tenant_id, resource)`: a violation of either is a taken name. */
  private def asConflict(resourceId: ResourceId)(error: Throwable): ResourceConflict | Throwable =
    if PostgresErrors.isUniqueViolation(error) then ResourceConflict(resourceId) else error

  override def updateAudienceRateLimits(resourceId: ResourceId, limits: List[AudienceRateLimit]): Task[Unit] =
    xa.connectMeasured("update-resource-audience-rate-limits"):
      sql"""
        UPDATE resources SET audience_rate_limits = $limits::jsonb WHERE resource_id = $resourceId
      """.update.run()
    .unit

  override def rotateSecret(resourceId: ResourceId, newSecret: Array[Byte]): Task[Boolean] =
    xa.connectMeasured("rotate-resource-secret"):
      sql"""
        UPDATE resources
        SET previous_secret = secret,
            secret = ${Secret(newSecret)}
        WHERE resource_id = $resourceId
          AND secret IS NOT NULL
          AND previous_secret IS NULL
      """.update.run()
    .map(_ > 0)

  override def initializeSecret(resourceId: ResourceId, secret: Array[Byte]): Task[Boolean] =
    xa.connectMeasured("initialize-resource-secret"):
      sql"""
        UPDATE resources
        SET secret = ${Secret(secret)}
        WHERE resource_id = $resourceId
          AND secret IS NULL
      """.update.run()
    .map(_ > 0)

  override def deletePreviousSecret(resourceId: ResourceId): Task[Unit] =
    xa.connectMeasured("delete-previous-resource-secret"):
      sql"""
        UPDATE resources
        SET previous_secret = NULL
        WHERE resource_id = $resourceId
      """.update.run()
    .unit

  override def deleteResource(
      resourceId: ResourceId,
  ): Task[Unit] =
    xa.connectMeasured("delete-resource"):
      sql"""DELETE FROM resources WHERE resource_id = $resourceId""".update.run()
    .unit

object PostgresResourceRepository:
  def live: ZLayer[TransactorZIO, Nothing, ResourceRepository] =
    ZLayer.fromFunction(PostgresResourceRepository(_))
