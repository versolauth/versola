package versola.util.postgres

import com.augustnagro.magnum.{Frag, sql}

object Fragments:

  /** The fragments put together with `separator` between them: the rows of a `VALUES`, the values of an `IN`.
    *
    * Joined in halves and not one after another: a fragment writes its parameters through the fragments it is made of, so a chain as long as
    * the list is as deep on the stack, and a list of 5000 values overflowed a thread of 1 MiB. In halves the depth is the logarithm of the
    * length. `parts` must not be empty. */
  def joined(parts: Seq[Frag], separator: Frag): Frag =
    def halves(from: IndexedSeq[Frag]): Frag =
      if from.sizeIs == 1 then from.head
      else
        val (left, right) = from.splitAt(from.size / 2)
        sql"${halves(left)}$separator${halves(right)}"
    halves(parts.toIndexedSeq)
