// SPDX-FileCopyrightText: Copyright (c) A-SIT Plus GmbH
// SPDX-License-Identifier: Apache-2.0

package at.asitplus.awesn1.serialization

import at.asitplus.awesn1.Asn1CustomStructure
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.withClue
import io.kotest.matchers.longs.shouldBeLessThan
import io.kotest.matchers.shouldBe
import kotlinx.serialization.KSerializer
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/*
 * Hash flooding through LenientSet.
 *
 * Decoding a SET OF into a LenientSet must not compare its members pairwise. Today `deserialize`, `hashCode`, `equals`
 * and `toValidatedSet` all build a hash set of the decoded members. Members whose hashes collide (which anyone can
 * construct for awesn1's value types, whose hashes are a fixed polynomial over the content bytes) then cost one
 * `equals` call per pair: O(n²) instead of O(n log n).
 *
 * These tests do not depend on any particular hash function. Their element type has a constant hash and counts its
 * `equals` calls, so they measure the algorithm, deterministically and on every platform. The real awesn1 types are
 * exercised with real collisions, timed, in crypto's jvmTest (`HashCollisionHardeningTest`).
 *
 * The complexity tests FAIL until LenientSet stops hashing decoded members, except `equals` between non-canonical
 * sets: those compare as lists today, which is linear, so that test guards against a regression. The semantics tests
 * pass today and must keep passing after the fix.
 */

/** Per test, because suites run concurrently. */
private class EqualsCounter {
    var calls = 0L
}

/** Distinct values that all share one hash code. Every `equals` call is counted. */
private class Colliding(val v: Int, private val counter: EqualsCounter) {
    override fun hashCode(): Int = 0
    override fun equals(other: Any?): Boolean {
        counter.calls++
        return other is Colliding && other.v == v
    }

    override fun toString() = "Colliding($v)"
}

/** Encodes [Colliding] as an ASN.1 INTEGER, so the wire format is a plain SET OF INTEGER. */
private class CollidingSerializer(private val counter: EqualsCounter) : KSerializer<Colliding> {
    override val descriptor = PrimitiveSerialDescriptor("at.asitplus.awesn1.serialization.Colliding", PrimitiveKind.INT)
    override fun serialize(encoder: Encoder, value: Colliding) = encoder.encodeInt(value.v)
    override fun deserialize(decoder: Decoder) = Colliding(decoder.decodeInt(), counter)
}

private fun EqualsCounter.decode(wire: Asn1Element): LenientSet<Colliding> =
    DER.decodeFromTlv(LenientSet.Serializer(CollidingSerializer(this)), wire)

val LenientSetHashCollisionTest by matrixSuite {

    // n·log2(n) ≈ 22 000 for n = 2 000. Pairwise comparison through a hash set whose members share one hash costs
    // about n²/2 = 2 000 000 `equals` calls. The budget sits between the two with an order of magnitude to spare.
    val n = 2_000
    val budget = 32L * n
    val pairwise = n.toLong() * n / 2

    /** Valid DER: canonical order, no duplicates. */
    val canonical = DER.encodeToTlv(LenientSet((0 until n).toSet()))

    /** Not DER: members in reverse order. Takes the wire-order-preserving path. */
    val unsorted = Asn1CustomStructure((0 until n).reversed().map { DER.encodeToTlv(it) }, Asn1Element.Tag.SET.tagValue)

    fun EqualsCounter.shouldStayBelowBudget(operation: String) =
        withClue("$operation: $calls equals() calls for $n members (budget $budget, pairwise would be about $pairwise)") {
            calls shouldBeLessThan budget
        }

    "complexity" - {
        "decoding a canonical SET OF does not compare members pairwise" {
            val counter = EqualsCounter()
            counter.decode(canonical).size shouldBe n
            counter.shouldStayBelowBudget("decode, canonical")
        }

        "decoding a non-canonical SET OF does not compare members pairwise" {
            val counter = EqualsCounter()
            counter.decode(unsorted).size shouldBe n
            counter.shouldStayBelowBudget("decode, non-canonical")
        }

        "hashCode of a decoded set does not compare members pairwise" {
            val counter = EqualsCounter()
            val decoded = counter.decode(canonical)
            counter.calls = 0
            decoded.hashCode()
            counter.shouldStayBelowBudget("hashCode")
        }

        "equals between decoded sets does not compare members pairwise" {
            val counter = EqualsCounter()
            val a = counter.decode(canonical)
            val b = counter.decode(canonical)
            counter.calls = 0
            (a == b) shouldBe true
            counter.shouldStayBelowBudget("equals")
        }

        "equals between non-canonical decoded sets does not compare members pairwise" {
            val counter = EqualsCounter()
            val a = counter.decode(unsorted)
            val b = counter.decode(unsorted)
            counter.calls = 0
            (a == b) shouldBe true
            counter.shouldStayBelowBudget("equals, non-canonical")
        }

        // toValidatedSet() returns a read-only view over the decoded, already deduplicated members.
        "toValidatedSet of a decoded set does not compare members pairwise" {
            val counter = EqualsCounter()
            val decoded = counter.decode(canonical)
            counter.calls = 0
            decoded.toValidatedSet().size shouldBe n
            counter.shouldStayBelowBudget("toValidatedSet")
        }

        // The returned sets are compared and hashed by callers, e.g. through the data classes holding them.
        // Their contains() is linear by design, and so is equals() if either set was not in DER order on the wire:
        // neither is exercised here. Callers check size() first.
        "comparing and hashing validated sets does not compare members pairwise" {
            val counter = EqualsCounter()
            val a = counter.decode(canonical).toValidatedSet()
            val b = counter.decode(canonical).toValidatedSet()
            counter.calls = 0
            (a == b) shouldBe true
            a.hashCode() shouldBe b.hashCode()
            counter.shouldStayBelowBudget("equals and hashCode of validated sets")
        }
    }

    // Small n: these check behaviour, not cost, and must hold before and after the fix.
    "semantics" - {
        val small = DER.encodeToTlv(LenientSet((0 until 10).toSet()))

        "a decoded canonical set equals a programmatic set with the same members" {
            val counter = EqualsCounter()
            val decoded = counter.decode(small)
            val programmatic = LenientSet((0 until 10).map { Colliding(it, counter) }.toSet())
            (decoded == programmatic) shouldBe true
            (programmatic == decoded) shouldBe true
            decoded.hashCode() shouldBe programmatic.hashCode()
            decoded.toValidatedSet().map { it.v }.toSet() shouldBe (0 until 10).toSet()
        }

        "a validated set iterates in wire order and has set semantics" {
            val counter = EqualsCounter()
            val wire = Asn1CustomStructure((0 until 10).reversed().map { DER.encodeToTlv(it) }, Asn1Element.Tag.SET.tagValue)
            val validated = counter.decode(wire).toValidatedSet()
            val programmatic = (0 until 10).map { Colliding(it, counter) }.toSet()
            validated.map { it.v } shouldBe (0 until 10).reversed().toList()
            (validated == programmatic) shouldBe true
            (programmatic == validated) shouldBe true
            validated.hashCode() shouldBe programmatic.hashCode()
            (Colliding(3, counter) in validated) shouldBe true
            (Colliding(10, counter) in validated) shouldBe false
            validated.containsAll(programmatic) shouldBe true
            (validated == (0 until 9).map { Colliding(it, counter) }.toSet()) shouldBe false

            val fromCanonical = counter.decode(DER.encodeToTlv(LenientSet((0 until 10).toSet()))).toValidatedSet()
            (validated == fromCanonical) shouldBe true
            (fromCanonical == validated) shouldBe true
            validated.hashCode() shouldBe fromCanonical.hashCode()
        }

        "a decoded canonical set re-encodes to the original bytes" {
            DER.encodeToTlv(LenientSet.Serializer(CollidingSerializer(EqualsCounter())), EqualsCounter().decode(small))
                .derEncoded shouldBe small.derEncoded
        }

        "a decoded non-canonical set keeps its wire order and re-encodes to the original bytes" {
            val wire = Asn1CustomStructure((0 until 10).reversed().map { DER.encodeToTlv(it) }, Asn1Element.Tag.SET.tagValue)
            val decoded = EqualsCounter().decode(wire)
            decoded.map { it.v } shouldBe (0 until 10).reversed().toList()
            DER.encodeToTlv(LenientSet.Serializer(CollidingSerializer(EqualsCounter())), decoded)
                .derEncoded shouldBe wire.derEncoded
        }

        "duplicates are kept, re-encode to the original bytes, and fail validation" {
            val wire = Asn1CustomStructure(
                listOf(DER.encodeToTlv(2), DER.encodeToTlv(1), DER.encodeToTlv(2)),
                Asn1Element.Tag.SET.tagValue,
            )
            val decoded = EqualsCounter().decode(wire)
            decoded.map { it.v } shouldBe listOf(2, 1, 2)
            DER.encodeToTlv(LenientSet.Serializer(CollidingSerializer(EqualsCounter())), decoded)
                .derEncoded shouldBe wire.derEncoded
            shouldThrow<Asn1Exception> { decoded.toValidatedSet() }
        }

        "duplicates in canonical order are detected too" {
            val wire = Asn1CustomStructure(
                listOf(DER.encodeToTlv(1), DER.encodeToTlv(2), DER.encodeToTlv(2)),
                Asn1Element.Tag.SET.tagValue,
            )
            val decoded = EqualsCounter().decode(wire)
            decoded.map { it.v } shouldBe listOf(1, 2, 2)
            shouldThrow<Asn1Exception> { decoded.toValidatedSet() }
        }
    }
}
