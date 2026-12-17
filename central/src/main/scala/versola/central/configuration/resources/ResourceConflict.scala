package versola.central.configuration.resources

/** The id, or the `(tenant, resource)` pair, that a write names is already taken by another resource. */
case class ResourceConflict(resourceId: ResourceId)
