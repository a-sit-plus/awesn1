package at.asitplus.awesn1.serialization

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.Asn1Time
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

/*
 * Tag confusion in the DER format: a property of type T must reject an element whose tag is not T's (or not the tag
 * its @Asn1Tag annotation implies). These tests assert that. Where the format accepts the wrong tag, the failure
 * message shows what it decoded the foreign content as.
 */

/** Fails unless [decode] throws (the DER format reports decoding errors as [SerializationException]). */
private fun shouldRejectTag(decode: () -> Any?) {
    val decoded = try {
        decode()
    } catch (_: SerializationException) {
        return
    } catch (_: at.asitplus.awesn1.Asn1Exception) {
        return
    }
    val shown = when (decoded) {
        is ByteArray -> decoded.toHexString()
        is Asn1String -> "${decoded::class.simpleName}(\"${decoded.value}\")"
        else -> decoded
    }
    throw AssertionError("accepted the wrong tag and decoded it as: $shown")
}

@Serializable data class TagConfusionOidBox(val value: ObjectIdentifier)
@Serializable data class TagConfusionAsn1IntegerBox(val value: Asn1Integer)
@Serializable data class TagConfusionIntBox(val value: Int)
@Serializable data class TagConfusionLongBox(val value: Long)
@Serializable data class TagConfusionBooleanBox(val value: Boolean)
@Serializable data class TagConfusionStringBox(val value: String)
@Serializable data class TagConfusionBytesBox(val value: ByteArray)
@Serializable data class TagConfusionBitStringBox(val value: Asn1BitString)
@Serializable data class TagConfusionTimeBox(val value: Asn1Time)
@Serializable data class TagConfusionImplicitIntBox(@property:Asn1Tag(tagNumber = 1u) val value: Int)
@Serializable data class TagConfusionImplicitOidBox(@property:Asn1Tag(tagNumber = 2u) val value: ObjectIdentifier)
@Serializable data class TagConfusionImplicitAsn1IntegerBox(@property:Asn1Tag(tagNumber = 3u) val value: Asn1Integer)
@Serializable data class TagConfusionImplicitTimeBox(@property:Asn1Tag(tagNumber = 4u) val value: Asn1Time)

private class Confusion(val property: String, val input: String, val hex: String, val decode: (ByteArray) -> Any?)

private val generalizedTime = "20250101000000Z".encodeToByteArray().toHexString()

private val propertyConfusions = listOf(
    Confusion("ObjectIdentifier", "a PrintableString holding the content bytes of 2.5.4.3 (commonName)", "3005130355 0403") { DER.decodeFromByteArray<TagConfusionOidBox>(it).value },
    Confusion("ObjectIdentifier", "an OCTET STRING", "3005040355 0403") { DER.decodeFromByteArray<TagConfusionOidBox>(it).value },
    Confusion("Asn1Integer", "a PrintableString \"US\"", "300413025553") { DER.decodeFromByteArray<TagConfusionAsn1IntegerBox>(it).value },
    Confusion("Int", "a PrintableString \"US\"", "300413025553") { DER.decodeFromByteArray<TagConfusionIntBox>(it).value },
    Confusion("Long", "an ENUMERATED", "30030a0105") { DER.decodeFromByteArray<TagConfusionLongBox>(it).value },
    Confusion("Boolean", "an INTEGER -1", "30030201ff") { DER.decodeFromByteArray<TagConfusionBooleanBox>(it).value },
    Confusion("String", "an OCTET STRING", "300404026162") { DER.decodeFromByteArray<TagConfusionStringBox>(it).value },
    Confusion("ByteArray", "a PrintableString", "300413026162") { DER.decodeFromByteArray<TagConfusionBytesBox>(it).value },
    Confusion("Asn1BitString", "an OCTET STRING", "3004040200ff") { DER.decodeFromByteArray<TagConfusionBitStringBox>(it).value },
    Confusion("Asn1Time", "a PrintableString holding a GeneralizedTime", "3011130f$generalizedTime") { DER.decodeFromByteArray<TagConfusionTimeBox>(it).value },
    Confusion("[1] IMPLICIT Int", "a [2] element", "3003820105") { DER.decodeFromByteArray<TagConfusionImplicitIntBox>(it).value },
    Confusion("[1] IMPLICIT Int", "the universal INTEGER tag", "3003020105") { DER.decodeFromByteArray<TagConfusionImplicitIntBox>(it).value },
    Confusion("[2] IMPLICIT ObjectIdentifier", "a [3] element", "3005830355 0403") { DER.decodeFromByteArray<TagConfusionImplicitOidBox>(it).value },
    Confusion("[2] IMPLICIT ObjectIdentifier", "the universal OBJECT IDENTIFIER tag", "3005060355 0403") { DER.decodeFromByteArray<TagConfusionImplicitOidBox>(it).value },
)

private val topLevelConfusions = listOf(
    Confusion("ObjectIdentifier", "a PrintableString holding the content bytes of 2.5.4.3 (commonName)", "130355 0403") { DER.decodeFromByteArray<ObjectIdentifier>(it) },
    Confusion("Asn1Integer", "a PrintableString \"US\"", "13025553") { DER.decodeFromByteArray<Asn1Integer>(it) },
    Confusion("Int", "a PrintableString \"US\"", "13025553") { DER.decodeFromByteArray<Int>(it) },
    Confusion("String", "an OCTET STRING", "04026162") { DER.decodeFromByteArray<String>(it) },
)

private fun String.der() = replace(" ", "").hexToByteArray()

val SerializationTagConfusionTest by matrixSuite {

    "A property" - {
        data("confusion", propertyConfusions, nameFn = { "of type ${it.property} rejects ${it.input}" }) test { case ->
            shouldRejectTag { case.decode(case.hex.der()) }
        }
    }

    "A top-level value" - {
        data("confusion", topLevelConfusions, nameFn = { "of type ${it.property} rejects ${it.input}" }) test { case ->
            shouldRejectTag { case.decode(case.hex.der()) }
        }
    }

    // Controls: the matching tags decode, so the rejections above are about the tag and nothing else.
    "Matching tags decode" - {
        "an OBJECT IDENTIFIER property" {
            DER.decodeFromByteArray<TagConfusionOidBox>("3005060355 0403".der()).value shouldBe ObjectIdentifier("2.5.4.3")
        }
        "an INTEGER property" {
            DER.decodeFromByteArray<TagConfusionIntBox>("3003020105".der()).value shouldBe 5
        }
        "a [1] IMPLICIT INTEGER property" {
            DER.decodeFromByteArray<TagConfusionImplicitIntBox>("3003810105".der()).value shouldBe 5
        }
        "a [2] IMPLICIT ObjectIdentifier property" {
            DER.decodeFromByteArray<TagConfusionImplicitOidBox>("3005820355 0403".der()).value shouldBe ObjectIdentifier("2.5.4.3")
        }
        "a [3] IMPLICIT Asn1Integer property" {
            DER.decodeFromByteArray<TagConfusionImplicitAsn1IntegerBox>("3003830105".der()).value shouldBe Asn1Integer(5)
        }
        "a [4] IMPLICIT Asn1Time property" {
            DER.decodeFromByteArray<TagConfusionImplicitTimeBox>("3011840f$generalizedTime".der()).value shouldBe Asn1Time("20250101000000Z")
        }
        "implicitly tagged awesn1 types round-trip" {
            val oid = TagConfusionImplicitOidBox(ObjectIdentifier("2.5.4.3"))
            DER.decodeFromByteArray<TagConfusionImplicitOidBox>(DER.encodeToByteArray(oid)) shouldBe oid
            val integer = TagConfusionImplicitAsn1IntegerBox(Asn1Integer(5))
            DER.decodeFromByteArray<TagConfusionImplicitAsn1IntegerBox>(DER.encodeToByteArray(integer)) shouldBe integer
        }
    }
}
