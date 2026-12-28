package versola.central.configuration.clients

import zio.json.JsonCodec
import zio.prelude.Equal
import zio.schema.*

/** OpenID Connect Dynamic Client Registration 1.0 §2 `application_type`: what kind of program the
  * client is, independent of how it authenticates ([[AuthMethod]]).
  *
  * The two used to be read as one thing -- a client with no credential was "native" -- which
  * stops holding for an app fronted by edge: it is native, yet edge authenticates for it with
  * `tls_client_auth` (#421). Stating the type separately keeps both facts.
  */
enum ApplicationType derives JsonCodec, Schema, Equal, CanEqual:
  /** A server-side or browser application. The default, and what every client registered
    * before this field existed is. */
  case web

  /** A mobile or desktop binary running on the user's own device. */
  case native
