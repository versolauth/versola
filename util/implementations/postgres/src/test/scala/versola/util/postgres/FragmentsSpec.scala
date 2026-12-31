package versola.util.postgres

import com.augustnagro.magnum.{Frag, sql}
import zio.*
import zio.test.*

import java.lang.reflect.{InvocationHandler, Method, Proxy}
import java.sql.PreparedStatement
import java.util.concurrent.atomic.AtomicReference
import scala.collection.mutable.ArrayBuffer

object FragmentsSpec extends ZIOSpecDefault:

  /** The parameters a fragment writes, in order, on a thread with the given stack: what the driver is handed when the statement runs. */
  private def written(fragment: Frag, stackBytes: Long): Task[Vector[(Int, Any)]] =
    ZIO.attemptBlocking {
      val seen = ArrayBuffer.empty[(Int, Any)]
      val handler: InvocationHandler = (_: Any, method: Method, arguments: Array[AnyRef]) =>
        if method.getName.startsWith("set") then seen += ((arguments(0).asInstanceOf[Int], arguments(1)))
        null
      val statement = Proxy.newProxyInstance(getClass.getClassLoader, Array(classOf[PreparedStatement]), handler).asInstanceOf[PreparedStatement]
      val failure = AtomicReference[Throwable]()
      val body: Runnable = () =>
        try
          fragment.writer.write(statement, 1)
          ()
        catch case error: Throwable => failure.set(error)
      val thread = Thread(null, body, "fragments-spec", stackBytes)
      thread.start()
      thread.join()
      Option(failure.get).foreach(throw _)
      seen.toVector
    }

  def spec = suite("Fragments.joined")(
    test("one fragment is itself, and several are put together with the separator between them, parameters in order") {
      val one = Fragments.joined(Seq(sql"${1}"), sql", ")
      val three = Fragments.joined(Seq(sql"${1}", sql"${2}", sql"${3}"), sql", ")
      for seen <- written(three, 1024 * 1024)
      yield assertTrue(
        one.sqlString == "?",
        three.sqlString == "?, ?, ?",
        three.params.toList == List(1, 2, 3),
        seen == Vector(1 -> 1, 2 -> 2, 3 -> 3),
      )
    },
    test("a list of 20000 values is written on a thread of 256 KiB: the depth does not grow with the length") {
      val values = (1 to 20000).toVector
      val joined = Fragments.joined(values.map(value => sql"$value"), sql", ")
      for seen <- written(joined, 256 * 1024)
      yield assertTrue(seen.size == 20000, seen.map(_._1) == values, seen.map(_._2) == values, joined.sqlString.count(_ == '?') == 20000)
    },
  )
