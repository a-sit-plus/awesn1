// SPDX-FileCopyrightText: Copyright (c) A-SIT Plus GmbH
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(at.asitplus.awesn1.InternalAwesn1Api::class)

package at.asitplus.awesn1.serialization

import at.asitplus.awesn1.Asn1Decodable
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Encodable
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1TagMismatchException
import at.asitplus.awesn1.ASN1_DESCRIPTOR_OPAQUE
import at.asitplus.awesn1.encoding.decodeFromDer
import at.asitplus.awesn1.encoding.encodeToDer
import at.asitplus.awesn1.runWrappingAs
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Marker interface for DER-aware kotlinx.serialization encoders.
 */
interface Asn1DerEncoder : Encoder

/**
 * Marker interface for DER-aware kotlinx.serialization decoders.
 */
interface Asn1DerDecoder : Decoder

/**
 * ASN.1-specific serializer providing kotlinx-serialization support. Implement this on
 * companion objects of classes implementing [Asn1Encodable] and set it as the [Asn1Encodable]'s
 * serializer to get full kotlinx-serialization support!
 */
interface Asn1Serializable<A : Asn1Element, T : Asn1Encodable<A>> :
    Asn1Decodable<A, T>,
    KSerializer<T> {

    /**
     * Leading ASN.1 tags this serializer can decode/encode.
     *
     * Use an empty set when leading tags cannot be inferred statically.
     */
    val leadingTags: Set<Asn1Element.Tag>

    override val descriptor: SerialDescriptor
        get() = SerialDescriptor(ASN1_DESCRIPTOR_OPAQUE, ByteArraySerializer().descriptor)

    /**
     * Decodes one ASN.1-backed value via DER bytes.
     *
     * Override this when you need a non-DER fallback representation.
     */
    @Throws(SerializationException::class)
    override fun deserialize(decoder: Decoder): T = runWrappingAs(a = ::SerializationException) {
        if (decoder !is Asn1DerDecoder) {
            throw SerializationException("Serializer ${descriptor.serialName} requires an ASN.1 DER decoder.")
        }
        ByteArraySerializer().deserialize(decoder).let { decodeFromDer(it) }
    }

    /**
     * Encodes one ASN.1-backed value via DER bytes.
     *
     * Override this when you need a non-DER fallback representation.
     */
    @Throws(SerializationException::class)
    override fun serialize(encoder: Encoder, value: T) = runWrappingAs(a = ::SerializationException) {
        if (encoder !is Asn1DerEncoder) {
            throw SerializationException("Serializer ${descriptor.serialName} requires an ASN.1 DER encoder.")
        }
        encoder.encodeSerializableValue(ByteArraySerializer(), value.encodeToDer())
    }
}

//TODO: extend to have two fallbacks:
// 1: for string formats (the fallback now)
// 2: for non-der binary formats like cose or protobuf. this will mos def get us huge performance gains
abstract class Asn1Serializer<A : Asn1Element, T : Asn1Encodable<A>>(
    override val leadingTags: Set<Asn1Element.Tag>,
    private val decodable: Asn1Decodable<A, T>,
    private val fallbackSerializer: KSerializer<T>? = null,
) : Asn1Serializable<A, T>, Asn1Decodable<A, T> by decodable {

    /** Decodes [src] after [verifyTag]. */
    @Throws(Asn1Exception::class)
    override fun decodeFromTlv(src: A, assertTag: Asn1Element.Tag?): T {
        verifyTag(src, assertTag)
        return decodable.doDecode(src)
    }

    /**
     * Checks the tag of [src]: against [assertTag] for an implicitly tagged element, otherwise against [leadingTags].
     */
    @Throws(Asn1TagMismatchException::class)
    override fun verifyTag(src: A, assertTag: Asn1Element.Tag?) {
        if (assertTag != null) {
            if (src.tag != assertTag) throw Asn1TagMismatchException(assertTag, src.tag)
        } else if (leadingTags.isNotEmpty() && src.tag !in leadingTags) {
            throw Asn1TagMismatchException(
                leadingTags.first(), src.tag,
                if (leadingTags.size > 1) "Expected one of $leadingTags." else null
            )
        }
    }

    override fun deserialize(decoder: Decoder): T = runWrappingAs(a = ::SerializationException) {
        if (decoder is Asn1DerDecoder) ByteArraySerializer().deserialize(decoder).let { decodeFromDer(it) }
        else fallbackSerializer?.deserialize(decoder)
            ?: throw SerializationException("Serializer ${descriptor.serialName} requires an ASN.1 DER decoder.")
    }

    override fun serialize(encoder: Encoder, value: T) = runWrappingAs(a = ::SerializationException) {
        if (encoder is Asn1DerEncoder) encoder.encodeSerializableValue(ByteArraySerializer(), value.encodeToDer())
        else fallbackSerializer?.serialize(encoder, value)
            ?: throw SerializationException("Serializer ${descriptor.serialName} requires an ASN.1 DER encoder.")
    }
}
