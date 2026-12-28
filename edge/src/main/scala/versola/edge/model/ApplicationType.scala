package versola.edge.model

import zio.json.JsonCodec

/** OpenID Connect Registration §2 `application_type`: the JSON value is the case name. */
enum ApplicationType derives JsonCodec, CanEqual:
  case web, native
