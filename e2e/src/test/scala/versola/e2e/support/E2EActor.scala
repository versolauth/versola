package versola.e2e.support

/** Who a spec says it is when it calls central's admin API itself, standing in for edge: central refuses a call that names no actor, and
  * a client credentials token's subject is the client, so the actor is a client (`actorId` and `actorClientId` are the same). The
  * client is one central knows, since a client is held to the permissions of its record: the one that provisions a deployment
  * (`bootstrap.utility-client`), which holds `access:escalate` and so may give any role and permission, as these specs do. */
object E2EActor:
  val clientId: String = sys.env.getOrElse("E2E_PROVISIONER_CLIENT_ID", "utils")

  /** The login of the administrator bootstrap seeds: the user the specs make the administrator of a tenant they create. */
  val adminLogin: String = sys.env.getOrElse("E2E_ADMIN_LOGIN", "admin")

  val query: List[(String, String)] = List("actorId" -> clientId, "actorClientId" -> clientId)
