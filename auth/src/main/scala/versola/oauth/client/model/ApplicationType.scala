package versola.oauth.client.model

import zio.json.JsonCodec
import zio.prelude.Equal
import zio.schema.*

/** OpenID Connect Dynamic Client Registration §2 `application_type`. Auth reads it for one
  * purpose only: telling an edge-fronted native client (see
  * [[OAuthClientRecord.isEdgeFrontedNative]]) from every other client, since its certificate
  * is edge's and identifies no installation.
  */
enum ApplicationType derives JsonCodec, Schema, Equal, CanEqual:
  case web
  case native
