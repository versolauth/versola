package versola.util

import zio.ZIO
import zio.test.*

import java.security.{PrivateKey, PublicKey, SecureRandom as JSecureRandom, Signature}
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.SecretKey

object SecurityServiceSpec extends ZIOSpecDefault:

  // One set per test: the registry is process-wide and ZIO Test runs tests of a suite in parallel.
  private def metricsFor(test: String) = AdmissionMetrics(Set(zio.metrics.MetricLabel("test", test)))
  private val queueMetrics = metricsFor("queue")
  private val interruptMetrics = metricsFor("interrupt")

  private def hash(service: SecurityService) =
    service.hashPassword(Secret("password".getBytes), Salt(Array.fill(16)(1.toByte)), Secret.Bytes16(Array.fill(16)(2.toByte)))

  private def gauge(metric: zio.metrics.Metric.Gauge[Double]): ZIO[Any, Nothing, Double] =
    metric.value.map(_.value)

  /** Polls until `condition` holds, with a bound, so a timing-dependent assertion cannot hang the suite. */
  private def eventually(condition: ZIO[Any, Nothing, Boolean], attempts: Int = 5000): ZIO[Any, Nothing, Boolean] =
    condition.flatMap: ok =>
      if ok then ZIO.succeed(true)
      else if attempts <= 0 then ZIO.succeed(false)
      else ZIO.sleep(zio.Duration.fromMillis(1)) *> eventually(condition, attempts - 1)

  /** A [[SecurityService]] that counts the private-key operations made through it. */
  private class CountingRsa(underlying: SecurityService) extends SecurityService:
    val unwraps = AtomicInteger(0)
    override def encryptAes256(data: Array[Byte], key: SecretKey) = underlying.encryptAes256(data, key)
    override def decryptAes256(data: Array[Byte], key: SecretKey) = underlying.decryptAes256(data, key)
    override def encryptRsa(data: Array[Byte], key: PublicKey) = underlying.encryptRsa(data, key)
    override def decryptRsa(data: Array[Byte], key: PrivateKey) = ZIO.succeed(unwraps.incrementAndGet()) *> underlying.decryptRsa(data, key)
    override def mac(secret: Secret, key: Array[Byte]) = underlying.mac(secret, key)
    override def hashPassword(password: Secret, salt: Salt, pepper: Secret.Bytes16) = underlying.hashPassword(password, salt, pepper)
    override def generateRsaKeyPair = underlying.generateRsaKeyPair
    override def generateEcKeyPair = underlying.generateEcKeyPair

  def spec = suite("SecurityService")(
    test("generateRsaKeyPair produces valid 2048-bit RSA key pair with timestamp-based ID") {
      for
        service <- ZIO.service[SecurityService]
        keyPair <- service.generateRsaKeyPair
      yield
        val jwk = keyPair.toPublicJwk
        val fieldsMap = jwk.fields.toMap
        val timestampPattern = "\\d{4}-\\d{2}-\\d{2}_\\d{2}-\\d{2}-\\d{2}-[0-9a-f]{6}".r

        assertTrue(
          // Key properties
          keyPair.publicKey.getAlgorithm == "RSA",
          keyPair.privateKey.getAlgorithm == "RSA",
          keyPair.publicKey.getModulus.bitLength() == 2048,
          // Key ID format (YYYY-MM-DD_HH-MM-SS-<6 hex>)
          timestampPattern.matches(keyPair.keyId),
          keyPair.keyId.length == 26,
          // JWK structure
          fieldsMap.contains("kty"),
          fieldsMap.contains("kid"),
          fieldsMap.contains("alg"),
          fieldsMap.contains("use"),
          fieldsMap.contains("n"), // modulus
          fieldsMap.contains("e"), // exponent
        )
    }.provide(SecurityService.live, SecureRandom.live),

    // CPU stops following demand once every permit is held, so the queue is what shows a pod at
    // its limit; both a hash that waits and one that gives up while waiting have to leave it right.
    test("admission metrics: queue and permits held while hashes wait, all back to zero after") {
      for
        service <- ZIO.service[SecurityService]
        fibers <- ZIO.foreach(1 to 4)(_ => hash(service).fork)
        sawQueue <- eventually(gauge(queueMetrics.waiting).map(_ >= 1.0))
        heldWhileQueued <- gauge(queueMetrics.inFlight)
        _ <- ZIO.foreachDiscard(fibers)(_.join)
        waiting <- gauge(queueMetrics.waiting)
        inFlight <- gauge(queueMetrics.inFlight)
        max <- gauge(queueMetrics.maxConcurrent)
      yield assertTrue(sawQueue, heldWhileQueued <= 1.0, waiting == 0.0, inFlight == 0.0, max == 1.0)
    }.provide(
      SecurityService.live(Argon2Config(maxConcurrent = 1), queueMetrics),
      SecureRandom.live,
    ) @@ zio.test.TestAspect.sequential @@ zio.test.TestAspect.withLiveClock,
    test("admission metrics: a hash interrupted while queued does not stay counted") {
      for
        service <- ZIO.service[SecurityService]
        running <- hash(service).fork
        queued <- ZIO.foreach(1 to 3)(_ => hash(service).fork)
        _ <- eventually(gauge(interruptMetrics.waiting).map(_ >= 1.0))
        _ <- ZIO.foreachDiscard(queued)(_.interrupt)
        _ <- running.join
        drained <- eventually(gauge(interruptMetrics.waiting).map(_ == 0.0))
        inFlight <- gauge(interruptMetrics.inFlight)
      yield assertTrue(drained, inFlight == 0.0)
    }.provide(
      SecurityService.live(Argon2Config(maxConcurrent = 1), interruptMetrics),
      SecureRandom.live,
    ) @@ zio.test.TestAspect.sequential @@ zio.test.TestAspect.withLiveClock,
    test("generated RSA keys can sign and verify data") {
      val originalData = "Hello, World! This is a test message.".getBytes("UTF-8")

      for
        service <- ZIO.service[SecurityService]
        keyPair <- service.generateRsaKeyPair
        // Sign data with private key
        signature <- ZIO.attemptBlocking {
          val signer = Signature.getInstance("SHA256withRSA")
          signer.initSign(keyPair.privateKey)
          signer.update(originalData)
          signer.sign()
        }
        // Verify signature with public key
        verified <- ZIO.attemptBlocking {
          val verifier = Signature.getInstance("SHA256withRSA")
          verifier.initVerify(keyPair.publicKey)
          verifier.update(originalData)
          verifier.verify(signature)
        }
        // Verify that wrong data fails verification
        wrongVerified <- ZIO.attemptBlocking {
          val verifier = Signature.getInstance("SHA256withRSA")
          verifier.initVerify(keyPair.publicKey)
          verifier.update("Wrong data".getBytes("UTF-8"))
          verifier.verify(signature)
        }
      yield assertTrue(
        signature.length > 0,
        verified == true,
        wrongVerified == false,
      )
    }.provide(SecurityService.live, SecureRandom.live),
    test("encryptRsa with public key round-trips via decryptRsa with private key") {
      val secret = "client-secret-payload".getBytes("UTF-8")

      for
        service <- ZIO.service[SecurityService]
        keyPair <- service.generateRsaKeyPair
        encrypted <- service.encryptRsa(secret, keyPair.publicKey)
        decrypted <- service.decryptRsa(encrypted, keyPair.privateKey)
      yield assertTrue(
        !encrypted.sameElements(secret),
        decrypted.sameElements(secret),
      )
    }.provide(SecurityService.live, SecureRandom.live),

    // The regression this guards: a synced edgeSigningKey's JWK document routinely exceeds
    // this, and did until encryptRsaHybrid existed -- `configuration/clients/sync` 500'd with
    // an uncaught IllegalBlockSizeException for any client that registered one.
    test("encryptRsa refuses data past the RSA-OAEP-SHA256 bound a 2048-bit key allows") {
      val tooLong = Array.fill(191)(1.toByte)

      for
        service <- ZIO.service[SecurityService]
        keyPair <- service.generateRsaKeyPair
        result <- service.encryptRsa(tooLong, keyPair.publicKey).exit
      yield assertTrue(result.isFailure)
    }.provide(SecurityService.live, SecureRandom.live),
    test("encryptRsaHybrid round-trips data past the plain encryptRsa bound via decryptRsaHybrid") {
      val tooLong = Array.tabulate(191)(_.toByte)

      for
        service <- ZIO.service[SecurityService]
        keyPair <- service.generateRsaKeyPair
        encrypted <- service.encryptRsaHybrid(tooLong, keyPair.publicKey)
        decrypted <- service.decryptRsaHybrid(encrypted, keyPair.privateKey)
      yield assertTrue(
        !encrypted.sameElements(tooLong),
        decrypted.sameElements(tooLong),
      )
    }.provide(SecurityService.live, SecureRandom.live),
    test("encryptRsaHybrid also round-trips data well within the plain encryptRsa bound") {
      val secret = "short session secret".getBytes("UTF-8")

      for
        service <- ZIO.service[SecurityService]
        keyPair <- service.generateRsaKeyPair
        encrypted <- service.encryptRsaHybrid(secret, keyPair.publicKey)
        decrypted <- service.decryptRsaHybrid(encrypted, keyPair.privateKey)
      yield assertTrue(decrypted.sameElements(secret))
    }.provide(SecurityService.live, SecureRandom.live),
    test("encryptRsaHybrid and hybridSealer take the session key from the SecureRandom service") {
      val fixed = Array.tabulate[Byte](32)(i => (i + 1).toByte)
      val drawn = AtomicInteger(0)
      val nonces = new JSecureRandom()
      val random = new SecureRandom:
        def nextBytes(length: Int) = ZIO.succeed:
          drawn.incrementAndGet()
          fixed.take(length)
        def nextHex(length: Int) = ZIO.dieMessage("unused")
        def nextNumeric(length: Int) = ZIO.dieMessage("unused")
        def nextAlphanumeric(length: Int) = ZIO.dieMessage("unused")
        def nextUUIDv7 = ZIO.dieMessage("unused")
        def setSeed(seed: Long) = ZIO.dieMessage("unused")
        def execute[A](fn: JSecureRandom => A) = ZIO.succeed(fn(nonces))

      for
        live <- ZIO.service[SecurityService]
        keyPair <- live.generateRsaKeyPair
        permits <- zio.Semaphore.make(1)
        service = SecurityService.Impl(random, permits)
        hybrid <- service.encryptRsaHybrid("payload".getBytes("UTF-8"), keyPair.publicKey)
        afterOne = drawn.get
        seal <- service.hybridSealer(keyPair.publicKey)
        boxed <- seal("payload".getBytes("UTF-8"))
        unwrapped <- ZIO.foreach(List(hybrid, boxed))(bytes => live.decryptRsa(bytes.take(256), keyPair.privateKey))
      yield assertTrue(afterOne == 1, drawn.get == 2, unwrapped.forall(_.sameElements(fixed)))
    }.provide(SecurityService.live, SecureRandom.live),
    suite("hybridSealer and hybridOpener")(
      test("the values of one sealer share one wrapped key, each with a nonce of its own, and each is read by decryptRsaHybrid") {
        val secret = "the same secret twice".getBytes("UTF-8")
        for
          service <- ZIO.service[SecurityService]
          keyPair <- service.generateRsaKeyPair
          seal <- service.hybridSealer(keyPair.publicKey)
          first <- seal(secret)
          second <- seal(secret)
          other <- service.hybridSealer(keyPair.publicKey).flatMap(_(secret))
          read <- ZIO.foreach(List(first, second, other))(service.decryptRsaHybrid(_, keyPair.privateKey))
        yield assertTrue(
          first.take(256).sameElements(second.take(256)),
          !first.drop(256).sameElements(second.drop(256)),
          // the nonce is the first 12 bytes of what follows the wrapped key
          !first.slice(256, 268).sameElements(second.slice(256, 268)),
          !other.take(256).sameElements(first.take(256)),
          read.forall(_.sameElements(secret)),
        )
      }.provide(SecurityService.live, SecureRandom.live),
      test("an opener unwraps the key of a sealed answer once, however many values it reads") {
        for
          service <- ZIO.service[SecurityService]
          counting = CountingRsa(service)
          keyPair <- service.generateRsaKeyPair
          seal <- service.hybridSealer(keyPair.publicKey)
          values = (1 to 200).map(n => s"secret-$n".getBytes("UTF-8")).toList
          sealed_ <- ZIO.foreach(values)(seal)
          open <- counting.hybridOpener(keyPair.privateKey)
          read <- ZIO.foreach(sealed_)(open)
        yield assertTrue(read.map(String(_, "UTF-8")) == values.map(String(_, "UTF-8")), counting.unwraps.get == 1)
      }.provide(SecurityService.live, SecureRandom.live),
      test("an opener reads values that each carry a key of their own, past the number of keys it holds") {
        for
          service <- ZIO.service[SecurityService]
          counting = CountingRsa(service)
          keyPair <- service.generateRsaKeyPair
          values = (1 to SecurityService.OpenerKeys + 4).map(n => s"secret-$n".getBytes("UTF-8")).toList
          each <- ZIO.foreach(values)(service.encryptRsaHybrid(_, keyPair.publicKey))
          open <- counting.hybridOpener(keyPair.privateKey)
          read <- ZIO.foreach(each ++ each)(open)
        yield assertTrue(
          read.map(String(_, "UTF-8")) == (values ++ values).map(String(_, "UTF-8")),
          // the first OpenerKeys are remembered and read again for nothing; the four past them are unwrapped both times
          counting.unwraps.get == SecurityService.OpenerKeys + 4 + 4,
        )
      }.provide(SecurityService.live, SecureRandom.live),
      test("an opener refuses a value sealed to another key, a value that was altered, and one too short to carry a key") {
        for
          service <- ZIO.service[SecurityService]
          keyPair <- service.generateRsaKeyPair
          another <- service.generateRsaKeyPair
          seal <- service.hybridSealer(keyPair.publicKey)
          sealed_ <- seal("secret".getBytes("UTF-8"))
          forOther <- service.hybridSealer(another.publicKey).flatMap(_("secret".getBytes("UTF-8")))
          open <- service.hybridOpener(keyPair.privateKey)
          good <- open(sealed_)
          altered = sealed_.updated(sealed_.length - 1, (sealed_.last ^ 1).toByte)
          // the key of this answer is already unwrapped when these are read: a remembered key must not let them through
          wrongKey <- open(forOther).exit
          tampered <- open(altered).exit
          grafted <- open(sealed_.take(256) ++ forOther.drop(256)).exit
          short <- open(sealed_.take(256)).exit
        yield assertTrue(String(good, "UTF-8") == "secret", wrongKey.isFailure, tampered.isFailure, grafted.isFailure, short.isFailure)
      }.provide(SecurityService.live, SecureRandom.live),
    ),
    test("generateEcKeyPair produces a P-256 key pair published as ES256") {
      for
        service <- ZIO.service[SecurityService]
        keyPair <- service.generateEcKeyPair
      yield
        val fieldsMap = keyPair.toPublicJwk.fields.toMap
        val timestampPattern = "\\d{4}-\\d{2}-\\d{2}_\\d{2}-\\d{2}-\\d{2}-[0-9a-f]{6}".r

        assertTrue(
          keyPair.publicKey.getAlgorithm == "EC",
          keyPair.privateKey.getAlgorithm == "EC",
          // ES256 is defined on P-256 only, so the curve is part of the contract.
          keyPair.publicKey.getParams.getCurve.getField.getFieldSize == 256,
          timestampPattern.matches(keyPair.keyId),
          keyPair.keyId.length == 26,
          fieldsMap.get("kty") == Some(zio.json.ast.Json.Str("EC")),
          fieldsMap.get("crv") == Some(zio.json.ast.Json.Str("P-256")),
          fieldsMap.get("alg") == Some(zio.json.ast.Json.Str("ES256")),
          fieldsMap.get("use") == Some(zio.json.ast.Json.Str("sig")),
          fieldsMap.contains("x"),
          fieldsMap.contains("y"),
          // The private half must never reach the published JWK.
          !fieldsMap.contains("d"),
        )
    }.provide(SecurityService.live, SecureRandom.live),
    test("keys generated within one second have distinct ids") {
      for
        service <- ZIO.service[SecurityService]
        ecKeys <- ZIO.foreach(1 to 300)(_ => service.generateEcKeyPair)
        rsaKeys <- ZIO.foreachPar(1 to 6)(_ => service.generateRsaKeyPair)
        ids = ecKeys.map(_.keyId) ++ rsaKeys.map(_.keyId)
      yield assertTrue(
        ids.distinct.size == ids.size,
        // the seconds are still the prefix: ids sort by the time the key was made
        ids.forall(_.matches("\\d{4}-\\d{2}-\\d{2}_\\d{2}-\\d{2}-\\d{2}-[0-9a-f]{6}")),
      )
    }.provide(SecurityService.live, SecureRandom.live),
    test("generated EC keys can sign and verify data") {
      val originalData = "Hello, World! This is a test message.".getBytes("UTF-8")

      for
        service <- ZIO.service[SecurityService]
        keyPair <- service.generateEcKeyPair
      yield
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.privateKey)
        signer.update(originalData)
        val signature = signer.sign()

        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(keyPair.publicKey)
        verifier.update(originalData)

        assertTrue(verifier.verify(signature))
    }.provide(SecurityService.live, SecureRandom.live),
  )
