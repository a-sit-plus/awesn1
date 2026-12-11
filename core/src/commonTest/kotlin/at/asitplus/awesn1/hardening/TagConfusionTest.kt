package at.asitplus.awesn1

import at.asitplus.awesn1.encoding.decodeToInt
import at.asitplus.awesn1.encoding.decodeToUtf8String
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/*
 * Tag confusion: a decoder for type T must reject an element whose tag is not T's, unless the caller asserts an
 * implicit tag. These tests assert that. Where a decoder accepts the wrong tag, the failure message shows what it
 * decoded the foreign content as.
 */

/** Fails unless [decode] throws an [Asn1Exception]. */
internal fun shouldRejectTag(decode: () -> Any?) {
    val decoded = try {
        decode()
    } catch (_: Asn1Exception) {
        return
    }
    val shown = (decoded as? Asn1String)?.let { "${it::class.simpleName}(\"${it.value}\")" } ?: decoded
    throw AssertionError("accepted the wrong tag and decoded it as: $shown")
}

private fun primitive(tag: Asn1Element.Tag, hex: String) = Asn1Primitive(tag, hex.hexToByteArray())

private fun contextTag(number: ULong) = Asn1Element.Tag(number, constructed = false, tagClass = TagClass.CONTEXT_SPECIFIC)

private class Confusion(
    val decoder: String,
    val input: String,
    val element: Asn1Primitive,
    val decode: (Asn1Primitive) -> Any?,
)

private val generalizedTime = "20250101000000Z".encodeToByteArray().toHexString()

private val confusions = listOf(
    Confusion("ObjectIdentifier", "a PrintableString holding the content bytes of 2.5.4.3 (commonName)",
        primitive(Asn1Element.Tag.STRING_PRINTABLE, "550403")) { ObjectIdentifier.decodeFromTlv(it) },
    Confusion("ObjectIdentifier", "an OCTET STRING", primitive(Asn1Element.Tag.OCTET_STRING, "550403")) { ObjectIdentifier.decodeFromTlv(it) },
    Confusion("ObjectIdentifier", "an INTEGER", primitive(Asn1Element.Tag.INT, "2a03")) { ObjectIdentifier.decodeFromTlv(it) },
    Confusion("Asn1Integer", "a PrintableString \"US\"", primitive(Asn1Element.Tag.STRING_PRINTABLE, "5553")) { Asn1Integer.decodeFromTlv(it) },
    Confusion("Asn1Integer", "an ENUMERATED", primitive(Asn1Element.Tag.ENUM, "05")) { Asn1Integer.decodeFromTlv(it) },
    Confusion("Asn1Integer", "an OCTET STRING", primitive(Asn1Element.Tag.OCTET_STRING, "0100")) { Asn1Integer.decodeFromTlv(it) },
    Confusion("Asn1Real", "an OCTET STRING holding binary REAL 1", primitive(Asn1Element.Tag.OCTET_STRING, "800001")) { Asn1Real.decodeFromTlv(it) },
    Confusion("Asn1Real", "an INTEGER", primitive(Asn1Element.Tag.INT, "800001")) { Asn1Real.decodeFromTlv(it) },
    Confusion("Asn1BitString", "an OCTET STRING", primitive(Asn1Element.Tag.OCTET_STRING, "00ff")) { Asn1BitString.decodeFromTlv(it) },
    Confusion("Asn1BitString", "a UTF8String", primitive(Asn1Element.Tag.STRING_UTF8, "0041")) { Asn1BitString.decodeFromTlv(it) },
    Confusion("Asn1Time", "a PrintableString holding a GeneralizedTime",
        primitive(Asn1Element.Tag.STRING_PRINTABLE, generalizedTime)) { Asn1Time.decodeFromTlv(it) },
    Confusion("Asn1Time", "an OCTET STRING holding a GeneralizedTime",
        primitive(Asn1Element.Tag.OCTET_STRING, generalizedTime)) { Asn1Time.decodeFromTlv(it) },
    Confusion("Asn1String.UTF8", "a PrintableString", primitive(Asn1Element.Tag.STRING_PRINTABLE, "6162")) { Asn1Utf8StringSerializer.decodeFromTlv(it) },
    Confusion("Asn1String.UTF8", "an OCTET STRING", primitive(Asn1Element.Tag.OCTET_STRING, "6162")) { Asn1Utf8StringSerializer.decodeFromTlv(it) },
    Confusion("Asn1String.Printable", "a UTF8String", primitive(Asn1Element.Tag.STRING_UTF8, "6162")) { Asn1PrintableStringSerializer.decodeFromTlv(it) },
    Confusion("Asn1String.IA5", "an OCTET STRING", primitive(Asn1Element.Tag.OCTET_STRING, "6162")) { Asn1Ia5StringSerializer.decodeFromTlv(it) },
    Confusion("Asn1String", "an OCTET STRING", primitive(Asn1Element.Tag.OCTET_STRING, "6162")) { Asn1String.decodeFromTlv(it) },
)

val TagConfusionTest by matrixSuite {

    "decodeFromTlv without an asserted tag" - {
        data("confusion", confusions, nameFn = { "${it.decoder} rejects ${it.input}" }) test { case ->
            shouldRejectTag { case.decode(case.element) }
        }
    }

    "decodeFromTlv with an asserted implicit tag" - {
        "rejects a different implicit tag" {
            shouldRejectTag { Asn1Integer.decodeFromTlv(primitive(contextTag(0u), "05"), contextTag(1u)) }
        }
        "rejects the universal tag when an implicit tag is asserted" {
            shouldRejectTag { Asn1Integer.decodeFromTlv(primitive(Asn1Element.Tag.INT, "05"), contextTag(0u)) }
        }
        "decodes an INTEGER under the asserted implicit tag" {
            Asn1Integer.decodeFromTlv(primitive(contextTag(0u), "05"), contextTag(0u)) shouldBe Asn1Integer(5)
        }
        "decodes an OBJECT IDENTIFIER under the asserted implicit tag" {
            ObjectIdentifier.decodeFromTlv(primitive(contextTag(1u), "550403"), contextTag(1u)) shouldBe ObjectIdentifier("2.5.4.3")
        }
    }

    // Controls: these paths already check the universal tag by default. They pass today and show the contrast.
    "Primitive helpers check the universal tag by default" - {
        "decodeToInt rejects a PrintableString" {
            shouldRejectTag { primitive(Asn1Element.Tag.STRING_PRINTABLE, "5553").decodeToInt() }
        }
        "readOid rejects a PrintableString" {
            shouldRejectTag { primitive(Asn1Element.Tag.STRING_PRINTABLE, "550403").readOid() }
        }
        "decodeToUtf8String rejects a PrintableString" {
            shouldRejectTag { primitive(Asn1Element.Tag.STRING_PRINTABLE, "6162").decodeToUtf8String() }
        }
    }
}
