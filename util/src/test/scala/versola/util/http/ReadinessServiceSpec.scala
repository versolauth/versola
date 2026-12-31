package versola.util.http

import zio.*
import zio.test.*

object ReadinessServiceSpec extends ZIOSpecDefault:

  def spec = suite("ReadinessService")(
    test("starts out not ready") {
      for
        service <- ReadinessService.make
        ready <- service.isReady
      yield assertTrue(!ready)
    },
    test("a shutdown takes a ready service out of rotation, and nothing but setReady puts it back") {
      for
        service <- ReadinessService.make
        _ <- service.setReady
        _ <- service.setNotReady
        notReady <- service.isReady
        _ <- service.setNotReady
        stillNotReady <- service.isReady
        _ <- service.setReady
        ready <- service.isReady
      yield assertTrue(!notReady, !stillNotReady, ready)
    },
    test("a ready service is ready only while what it depends on answers true, and a service that is not ready does not ask") {
      for
        service <- ReadinessService.make
        serving <- Ref.make(true)
        asked <- Ref.make(0)
        _ <- service.dependsOn(asked.update(_ + 1) *> serving.get)
        before <- service.isReady
        askedBefore <- asked.get
        _ <- service.setReady
        ready <- service.isReady
        _ <- serving.set(false)
        down <- service.isReady
        _ <- serving.set(true)
        back <- service.isReady
      yield assertTrue(!before, askedBefore == 0, ready, !down, back)
    },
    test("becomes ready after setReady and stays ready") {
      for
        service <- ReadinessService.make
        _ <- service.setReady
        ready <- service.isReady
        _ <- service.setReady
        stillReady <- service.isReady
      yield assertTrue(ready, stillReady)
    },
  )
