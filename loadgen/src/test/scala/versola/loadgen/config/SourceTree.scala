package versola.loadgen.config

import zio.{Task, ZIO}

import java.nio.file.{Files, Path, Paths}

/** Reads files of other modules of this repository, for the guards that compare two hand-kept
  * copies of one fact across a module boundary loadgen deliberately does not cross in its build.
  *
  * sbt runs a module's tests from the repository root or from the module directory depending on
  * the fork settings, so the repository root is found by walking up from the working directory
  * instead of assumed. A missing file fails the guard with the path it looked for: a guard that
  * skipped itself would stop guarding without anyone noticing.
  */
object SourceTree:

  def read(relative: String): Task[String] =
    ZIO.attemptBlocking:
      val found = Iterator
        .iterate(Option(Paths.get(sys.props("user.dir")).toAbsolutePath))(_.flatMap(dir => Option(dir.getParent)))
        .takeWhile(_.isDefined)
        .flatten
        .map(_.resolve(relative))
        .find(Files.isRegularFile(_))
      found match
        case Some(path) => Files.readString(path)
        case None => throw IllegalStateException(s"$relative not found above ${sys.props("user.dir")}")
