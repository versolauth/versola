package versola.util

import java.nio.charset.StandardCharsets

/** Files that are part of the build. A missing one is a broken build, so reading it throws. */
object ClasspathResource:
  def bytes(path: String): Array[Byte] =
    val stream = Option(getClass.getClassLoader.getResourceAsStream(path)).getOrElse:
      throw IllegalStateException(s"Classpath resource $path is missing")
    try stream.readAllBytes()
    finally stream.close()

  def text(path: String): String = String(bytes(path), StandardCharsets.UTF_8)
