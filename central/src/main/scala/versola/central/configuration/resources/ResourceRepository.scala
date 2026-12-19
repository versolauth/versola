package versola.central.configuration.resources

import versola.central.configuration.clients.ClientId
import versola.central.configuration.partners.PartnerId
import versola.central.configuration.tenants.TenantId
import versola.central.configuration.{PatchAudience, ResourceUri}
import versola.util.CacheSource
import zio.{IO, Task}

trait ResourceRepository extends CacheSource[Vector[ResourceRecord]]:

  def getAll: Task[Vector[ResourceRecord]]

  def findResource(
      resourceId: ResourceId,
  ): Task[Option[ResourceRecord]]

  /** The resource and the limits it sets for its audience are written together, or not at all. */
  def createResource(
      tenantId: TenantId,
      resourceId: ResourceId,
      resource: ResourceUri,
      audience: List[ClientId],
      endpoints: Vector[ResourceEndpointRecord],
      secret: Option[Array[Byte]],
      partnerId: Option[PartnerId],
      audienceRateLimits: List[AudienceRateLimit],
  ): IO[ResourceConflict | Throwable, Unit]

  def updateResource(
      resourceId: ResourceId,
      resourcePatch: Option[ResourceUri],
      audiencePatch: PatchAudience,
      addEndpoints: Vector[ResourceEndpointRecord],
      deleteEndpoints: Set[ResourceEndpointId],
  ): IO[ResourceConflict | Throwable, Unit]

  /** Replaces the limits the resource sets for its audience clients (an empty list removes them). */
  def updateAudienceRateLimits(resourceId: ResourceId, limits: List[AudienceRateLimit]): Task[Unit]

  /** Returns true only when an internal resource with no pending rotation was rotated. */
  def rotateSecret(resourceId: ResourceId, newSecret: Array[Byte]): Task[Boolean]

  /** Converts a public resource to internal exactly once without creating a rotation grace period. */
  def initializeSecret(resourceId: ResourceId, secret: Array[Byte]): Task[Boolean]

  def deletePreviousSecret(resourceId: ResourceId): Task[Unit]

  def deleteResource(
      resourceId: ResourceId,
  ): Task[Unit]
