// SPDX-FileCopyrightText: Copyright (c) A-SIT Plus GmbH
// SPDX-License-Identifier: Apache-2.0

package at.asitplus.awesn1.serialization

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Structure
import at.asitplus.awesn1.InternalAwesn1Api
import at.asitplus.awesn1.serialization.internal.asNamedSetDescriptor
import at.asitplus.awesn1.serialization.internal.DerDecoder as InternalDerDecoder
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.CompositeDecoder
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.encoding.decodeStructure
import kotlinx.serialization.encoding.encodeCollection

/**
 * An ASN.1 `SET OF` that retains and re-encodes malformed wire order and duplicates when decoded.
 * Programmatically created instances accept a [Set] and therefore have set semantics.
 *
 * Decoded members are never hashed: their hashes are attacker-controlled, and a hash-based set of colliding members
 * costs one `equals` call per pair. Order and duplicates come from [Asn1Structure.isActuallySorted] and
 * [Asn1Structure.containsDuplicates], which compare encodings.
 */
@Serializable(with = LenientSet.Serializer::class)
class LenientSet<T> private constructor(
    private val elements: Collection<T>,
    private val preserveWireOrder: Boolean,
    private val hasDuplicates: Boolean = false,
) : Collection<T> by elements {

    constructor(values: Set<T> = emptySet()) : this(values.toSet(), preserveWireOrder = false)

    /**
     * Returns these elements as a set, or throws if decoded input contained duplicates.
     *
     * A decoded set is returned as a view, without hashing its members. Its [Set.contains] is linear. Real-world
     * `SET OF` values hold a handful of members; if yours come from untrusted input, check [Set.size] before looking
     * members up or copying them into a hash-based set.
     */
    @Throws(Asn1Exception::class)
    fun toValidatedSet(): Set<T> {
        if (hasDuplicates) throw Asn1Exception("ASN.1 SET OF contains duplicate elements")
        return asSet()
    }

    /** Only call when duplicate-free. */
    @Suppress("UNCHECKED_CAST")
    private fun asSet(): Set<T> = elements as? Set<T> ?: ListSet(elements as List<T>, isDerSorted = !preserveWireOrder)

    override fun equals(other: Any?): Boolean = when {
        this === other -> true
        other !is LenientSet<*> || preserveWireOrder != other.preserveWireOrder -> false
        preserveWireOrder -> elements.toList() == other.elements.toList()
        else -> asSet() == other.asSet()
    }

    override fun hashCode(): Int = 31 * preserveWireOrder.hashCode() +
            if (preserveWireOrder) elements.toList().hashCode() else asSet().hashCode()

    /** Duplicate-free [list] as a [Set], without hashing its members: [contains] is linear. */
    private class ListSet<T>(private val list: List<T>, private val isDerSorted: Boolean) : AbstractSet<T>() {
        override val size get() = list.size
        override fun iterator() = list.iterator()

        override fun equals(other: Any?): Boolean = when {
            other is ListSet<*> && isDerSorted && other.isDerSorted -> list == other.list
            other is Set<*> && other !is ListSet<*> -> other == this // let a hash-based set do the lookups
            else -> super.equals(other)
        }

        override fun hashCode() = super.hashCode()
    }

    class Serializer<T>(private val elementSerializer: KSerializer<T>) : KSerializer<LenientSet<T>> {
        private val listDescriptor = ListSerializer(elementSerializer).descriptor
        override val descriptor: SerialDescriptor = listDescriptor.asNamedSetDescriptor(SERIAL_NAME)
        private val wireOrderDescriptor: SerialDescriptor =
            listDescriptor.asNamedSetDescriptor(SERIAL_NAME, sortChildren = false)

        override fun serialize(encoder: Encoder, value: LenientSet<T>) =
            encoder.encodeCollection(if (value.preserveWireOrder) wireOrderDescriptor else descriptor, value.size) {
                value.forEachIndexed { index, element ->
                    encodeSerializableElement(descriptor, index, elementSerializer, element)
                }
            }

        override fun deserialize(decoder: Decoder): LenientSet<T> {
            val wire = (decoder as? InternalDerDecoder)?.peekCurrentElementOrNull()?.asStructure()
            return decoder.decodeStructure(descriptor) {
                val elements = mutableListOf<T>()
                while (true) {
                    val index = decodeElementIndex(descriptor)
                    if (index == CompositeDecoder.DECODE_DONE) break
                    elements += decodeSerializableElement(descriptor, index, elementSerializer)
                }
                if (wire != null && wire.children.size == elements.size) {
                    // Compare encodings, never hash the members.
                    val hasDuplicates = @OptIn(InternalAwesn1Api::class) wire.containsDuplicates
                    LenientSet(elements, preserveWireOrder = !wire.isActuallySorted || hasDuplicates, hasDuplicates)
                } else {
                    // Not decoded from DER: there are no encodings to sort.
                    val uniqueElements = elements.toSet()
                    val hasDuplicates = uniqueElements.size != elements.size
                    val preserveWireOrder = decoder is DerDecoder && (wire?.isActuallySorted != true || hasDuplicates)
                    LenientSet(if (preserveWireOrder) elements else uniqueElements, preserveWireOrder, hasDuplicates)
                }
            }
        }

        private companion object {
            const val SERIAL_NAME = "at.asitplus.awesn1.serialization.LenientSet"
        }
    }
}

