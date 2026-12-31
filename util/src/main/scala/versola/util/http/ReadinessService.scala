package versola.util.http

import zio.*

trait ReadinessService:
  def isReady: UIO[Boolean]
  def setReady: UIO[Unit]

  /** Takes the service out of rotation: from the start of a shutdown, so that a balancer stops sending it requests while it
    * drains, instead of finding out when the port closes.
    */
  def setNotReady: UIO[Unit]

  /** Makes being ready depend on `check` as well, from now on: a service that was set ready is ready only while `check` answers true
    * (`VersolaApp.serving`). It is asked at every reading, so it has to be cheap: a value something else keeps, not a call.
    */
  def dependsOn(check: UIO[Boolean]): UIO[Unit]

object ReadinessService:
  val make =
    for
      ref <- Ref.make(false)
      serving <- Ref.make[UIO[Boolean]](ZIO.succeed(true))
    yield new ReadinessService:
      def isReady: UIO[Boolean] = ref.get.flatMap(ready => if ready then serving.get.flatten else ZIO.succeed(false))
      def setReady: UIO[Unit] = ref.set(true)
      def setNotReady: UIO[Unit] = ref.set(false)
      def dependsOn(check: UIO[Boolean]): UIO[Unit] = serving.set(check)
