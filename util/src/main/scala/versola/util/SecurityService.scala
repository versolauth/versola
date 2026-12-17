package versola.util

import org.apache.commons.codec.digest.Blake3
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import zio.{Chunk, Clock, Ref, Semaphore, Task, UIO, URLayer, ZIO, ZLayer}

import java.security.interfaces.{ECPrivateKey, ECPublicKey, RSAPrivateKey, RSAPublicKey}
import java.security.spec.ECGenParameterSpec
import java.security.{KeyPairGenerator, PrivateKey, PublicKey}
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import javax.crypto.spec.{GCMParameterSpec, SecretKeySpec}
import javax.crypto.{Cipher, SecretKey}

trait SecurityService:
  def encryptAes256(data: Array[Byte], key: SecretKey): Task[Array[Byte]]
  def decryptAes256(data: Array[Byte], key: SecretKey): Task[Array[Byte]]

  def encryptRsa(data: Array[Byte], key: PublicKey): Task[Array[Byte]]
  def decryptRsa(data: Array[Byte], key: PrivateKey): Task[Array[Byte]]

  /** 32 fresh bytes for the AES-256 key of a hybrid ciphertext, drawn from the [[SecureRandom]] service like every other secret of this one.
    * The trait cannot reach that service, so an implementer that composes hybrid encryption from the members above says where the bytes
    * come from; one that does not is refused here, rather than drawing a key from a source nobody accounts for. */
  protected def newSessionKeyBytes: UIO[Array[Byte]] =
    ZIO.dieMessage("this SecurityService draws no session key: it has no SecureRandom, so it overrides newSessionKeyBytes or does not seal hybrid")

  /** RSA-OAEP-SHA256 caps a single [[encryptRsa]] call at `keySizeBytes - 66` bytes -- 190 for
    * the 2048-bit keys [[generateRsaKeyPair]] issues -- so anything registration lets grow
    * past that (an edge signing key's full JWK document, say) throws
    * `IllegalBlockSizeException` rather than a typed failure a caller could react to.
    *
    * Wraps a fresh AES-256 key with [[encryptRsa]] (32 bytes, always within the limit) and
    * encrypts the actual payload under it with [[encryptAes256]], so the RSA bound never
    * applies to the caller's data at all. Composed from the abstract members above and
    * [[newSessionKeyBytes]]; [[SecurityService.Impl]] supplies the latter from its SecureRandom.
    */
  def encryptRsaHybrid(data: Array[Byte], key: PublicKey): Task[Array[Byte]] =
    for
      sessionKeyBytes <- newSessionKeyBytes
      wrappedKey <- encryptRsa(sessionKeyBytes, key)
      encryptedPayload <- encryptAes256(data, new SecretKeySpec(sessionKeyBytes, "AES"))
    yield wrappedKey ++ encryptedPayload

  /** The [[encryptRsaHybrid]] counterpart: splits at the RSA modulus size (deterministic from
    * `key` alone, so no length has to be carried on the wire), unwraps the session key with
    * [[decryptRsa]], then [[decryptAes256]]s the remainder under it.
    */
  def decryptRsaHybrid(data: Array[Byte], key: PrivateKey): Task[Array[Byte]] =
    for
      rsaKeySize <- ZIO.attempt(key.asInstanceOf[RSAPrivateKey].getModulus.bitLength / 8)
      _ <- ZIO.attempt {
        if data.length <= rsaKeySize then
          throw new IllegalArgumentException(
            s"hybrid ciphertext of ${data.length} bytes is no longer than the $rsaKeySize-byte wrapped key",
          )
      }
      (wrappedKey, encryptedPayload) = data.splitAt(rsaKeySize)
      sessionKeyBytes <- decryptRsa(wrappedKey, key)
      payload <- decryptAes256(encryptedPayload, new SecretKeySpec(sessionKeyBytes, "AES"))
    yield payload

  /** [[encryptRsaHybrid]] for the many values of one answer to one recipient: the session key is made and wrapped once, and every
    * value is encrypted under it with a nonce of its own ([[encryptAes256]] draws one per call). Each result is a hybrid ciphertext
    * like any other, wrapped key first, so [[decryptRsaHybrid]] reads it; a reader that expects many uses [[hybridOpener]] and
    * unwraps the key once.
    *
    * Why: the private-key operation is the cost of this transport (about a millisecond), and a sync answer carries a secret for
    * every client, so a cell paid it once per client on every refresh. The session key lives as long as the function that is
    * returned: make one per answer and let it go. AES-GCM with random 96-bit nonces is good for far more messages under one key
    * (NIST SP 800-38D: 2^32) than an answer has values.
    */
  def hybridSealer(key: PublicKey): Task[Array[Byte] => Task[Array[Byte]]] =
    for
      sessionKeyBytes <- newSessionKeyBytes
      wrappedKey <- encryptRsa(sessionKeyBytes, key)
      sessionKey = new SecretKeySpec(sessionKeyBytes, "AES")
    yield (data: Array[Byte]) => encryptAes256(data, sessionKey).map(wrappedKey ++ _)

  /** [[decryptRsaHybrid]] for the many values of one answer: a wrapped key that was already unwrapped is not unwrapped again, so an
    * answer sealed with [[hybridSealer]] costs one private-key operation. Values that each carry a key of their own are read as
    * well, each at its own cost. At most [[SecurityService.OpenerKeys]] session keys are held, for as long as the function that is
    * returned: make one per answer and let it go.
    */
  def hybridOpener(key: PrivateKey): UIO[Array[Byte] => Task[Array[Byte]]] =
    Ref.make(Map.empty[Chunk[Byte], Either[Throwable, SecretKey]]).map: unwrapped =>
      (data: Array[Byte]) =>
        for
          rsaKeySize <- ZIO.attempt(key.asInstanceOf[RSAPrivateKey].getModulus.bitLength / 8)
          _ <- ZIO.attempt {
            if data.length <= rsaKeySize then
              throw new IllegalArgumentException(
                s"hybrid ciphertext of ${data.length} bytes is no longer than the $rsaKeySize-byte wrapped key",
              )
          }
          (wrappedKey, encryptedPayload) = data.splitAt(rsaKeySize)
          wrapped = Chunk.fromArray(wrappedKey)
          known <- unwrapped.get.map(_.get(wrapped))
          outcome <- known match
            case Some(outcome) => ZIO.succeed(outcome)
            case None =>
              // A key that does not unwrap is remembered as well: an answer sealed to another key of the reader (the one before a
              // switch) would otherwise cost a failed private-key operation for every value in it.
              decryptRsa(wrappedKey, key).map(bytes => new SecretKeySpec(bytes, "AES"): SecretKey).either.tap: outcome =>
                unwrapped.update(held => if held.sizeIs < SecurityService.OpenerKeys then held.updated(wrapped, outcome) else held)
          sessionKey <- ZIO.fromEither(outcome)
          payload <- decryptAes256(encryptedPayload, sessionKey)
        yield payload

  def mac(secret: Secret, key: Array[Byte]): Task[MAC]

  def hashPassword(password: Secret, salt: Salt, pepper: Secret.Bytes16): Task[MAC]

  def generateRsaKeyPair: UIO[RsaKeyPair]

  /** A P-256 keypair, the only curve [[JWT.Algorithm.ES256]] signs on. */
  def generateEcKeyPair: UIO[EcKeyPair]

object SecurityService:
  /** How many unwrapped session keys a [[SecurityService.hybridOpener]] holds: an answer sealed once needs one, and one per key
    * the sender is switching between; values past that are read without being remembered. */
  val OpenerKeys: Int = 8

  /** Used by services that never hash passwords (central, edge); auth passes its configured
    * `Argon2Config`.
    */
  def live: URLayer[SecureRandom, SecurityService] =
    live(Argon2Config.default)

  def live(argon2Config: Argon2Config): URLayer[SecureRandom, SecurityService] =
    live(argon2Config, AdmissionMetrics.default)

  def live(argon2Config: Argon2Config, metrics: AdmissionMetrics): URLayer[SecureRandom, SecurityService] =
    ZLayer.fromZIO {
      for
        secureRandom <- ZIO.service[SecureRandom]
        hashingSemaphore <- Semaphore.make(argon2Config.maxConcurrent.toLong)
        _ <- metrics.maxConcurrent.set(argon2Config.maxConcurrent.toDouble)
        // Registered at zero now: a gauge nobody has touched is not in /metrics, and an autoscaler or an
        // alert on `argon2_hashes_waiting` would see no series at all until the first login.
        _ <- metrics.waiting.set(0.0) *> metrics.inFlight.set(0.0)
      yield Impl(secureRandom, hashingSemaphore, metrics)
    }

  private val KeyIdTimestamp = DateTimeFormatter.ofPattern("yyyy-MM-dd_HH-mm-ss")

  /** `yyyy-MM-dd_HH-mm-ss-<6 hex>`: the second the key was made in (UTC) and three random bytes. The timestamp alone made two keys
    * generated within one second collide, and `kid` has to be unique in a JWKS and in a client's key set. */
  private[util] def keyId(now: java.time.Instant, suffix: Array[Byte]): String =
    s"${KeyIdTimestamp.format(now.atZone(ZoneOffset.UTC))}-${suffix.map(b => f"${b & 0xff}%02x").mkString}"

  class Impl(secureRandom: SecureRandom, hashingSemaphore: Semaphore, metrics: AdmissionMetrics = AdmissionMetrics.default) extends SecurityService:

    override protected def newSessionKeyBytes: UIO[Array[Byte]] = secureRandom.nextBytes(32)

    private val Algorithm = "AES"
    private val Transformation = "AES/GCM/NoPadding"
    private val RsaTransformation = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
    private val GcmIvLength = 12
    private val GcmTagLength = 16

    // Argon2id parameters following OWASP recommendations
    // Memory: 19 MiB (19456 KiB), Iterations: 2, Parallelism: 1
    private val Argon2MemoryKiB = 19456
    private val Argon2Iterations = 2
    private val Argon2Parallelism = 1
    private val Argon2HashLength = 32 // 32 bytes = 256 bits

    override def encryptAes256(data: Array[Byte], key: SecretKey): Task[Array[Byte]] =
      ZIO.blocking:
        for
          iv <- ZIO.succeed(new Array[Byte](GcmIvLength))
          _ <- secureRandom.execute(_.nextBytes(iv))
          gcmSpec = new GCMParameterSpec(GcmTagLength * 8, iv)
          encrypted <- ZIO.attempt:
            val cipher = Cipher.getInstance(Transformation)
            cipher.init(Cipher.ENCRYPT_MODE, key, gcmSpec)
            cipher.doFinal(data)
        yield iv ++ encrypted

    override def decryptAes256(data: Array[Byte], key: SecretKey): Task[Array[Byte]] =
      ZIO.attemptBlocking {
        if data.length < GcmIvLength + GcmTagLength then
          throw new IllegalArgumentException("Invalid encrypted data length")

        val cipher = Cipher.getInstance(Transformation)

        val iv = data.take(GcmIvLength)
        val encrypted = data.drop(GcmIvLength)

        val gcmSpec = new GCMParameterSpec(GcmTagLength * 8, iv)
        cipher.init(Cipher.DECRYPT_MODE, key, gcmSpec)

        cipher.doFinal(encrypted)
      }

    override def encryptRsa(data: Array[Byte], key: PublicKey): Task[Array[Byte]] =
      ZIO.attemptBlocking:
        val cipher = Cipher.getInstance(RsaTransformation)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.doFinal(data)

    override def decryptRsa(data: Array[Byte], key: PrivateKey): Task[Array[Byte]] =
      ZIO.attemptBlocking:
        val cipher = Cipher.getInstance(RsaTransformation)
        cipher.init(Cipher.DECRYPT_MODE, key)
        cipher.doFinal(data)

    override def mac(data: Secret, key: Array[Byte]): Task[MAC] =
      ZIO.succeed:
        val mac = Array.ofDim[Byte](32)
        Blake3.initKeyedHash(key)
          .update(data)
          .doFinalize(mac)
        MAC(mac)

    override def hashPassword(password: Secret, salt: Salt, pepper: Secret.Bytes16): Task[MAC] =
      val hashEffect = ZIO.attemptBlocking {
        // Combine salt and pepper as additional data
        val params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
          .withVersion(Argon2Parameters.ARGON2_VERSION_13)
          .withIterations(Argon2Iterations)
          .withMemoryAsKB(Argon2MemoryKiB)
          .withParallelism(Argon2Parallelism)
          .withSalt(salt)
          .withAdditional(pepper)
          .build()

        val generator = new Argon2BytesGenerator()
        generator.init(params)

        val hash = Array.ofDim[Byte](Argon2HashLength)
        generator.generateBytes(password, hash)
        MAC(hash)
      }
      // Admission control: Argon2id holds ~19 MiB of heap per in-flight hash, so unbounded
      // concurrency (this runs on ZIO's unbounded blocking pool) is an OOM vector under login
      // load. The semaphore caps concurrent hashes; excess requests queue as cheap fibers
      // instead of each claiming 19 MiB up front.
      //
      // Observed through AdmissionMetrics (queue, permits held, wait, hash time): CPU alone cannot
      // tell a pod that has capacity from one whose permits are all taken.
      metrics.admitted[Any, Throwable, MAC](effect => hashingSemaphore.withPermit(effect))(hashEffect)

    private def keyIdSuffix: UIO[Array[Byte]] = secureRandom.nextBytes(3)

    override def generateRsaKeyPair: UIO[RsaKeyPair] =
      for
        now <- Clock.instant
        keyPair <- ZIO.succeedBlocking:
          val gen = KeyPairGenerator.getInstance("RSA")
          gen.initialize(2048)
          gen.generateKeyPair()
        suffix <- keyIdSuffix
      yield
        val publicKey = keyPair.getPublic.asInstanceOf[RSAPublicKey]
        val privateKey = keyPair.getPrivate.asInstanceOf[RSAPrivateKey]

        RsaKeyPair(
          keyId = SecurityService.keyId(now, suffix),
          publicKey = publicKey,
          privateKey = privateKey,
        )

    override def generateEcKeyPair: UIO[EcKeyPair] =
      for
        now <- Clock.instant
        keyPair <- ZIO.succeedBlocking:
          val gen = KeyPairGenerator.getInstance("EC")
          gen.initialize(ECGenParameterSpec("secp256r1"))
          gen.generateKeyPair()
        suffix <- keyIdSuffix
      yield EcKeyPair(
        keyId = SecurityService.keyId(now, suffix),
        publicKey = keyPair.getPublic.asInstanceOf[ECPublicKey],
        privateKey = keyPair.getPrivate.asInstanceOf[ECPrivateKey],
      )
