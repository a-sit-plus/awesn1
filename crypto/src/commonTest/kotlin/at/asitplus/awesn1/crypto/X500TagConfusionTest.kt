package at.asitplus.awesn1.crypto

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.awesn1.crypto.pki.X500Name
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.serialization.DER
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldNotBe
import kotlinx.serialization.SerializationException
import kotlinx.serialization.decodeFromByteArray

/*
 * A spoofed attribute type: `13 03 55 04 03` is a PrintableString whose content bytes happen to be the content of
 * OID 2.5.4.3 (commonName). A strict parser rejects the name; a decoder that ignores the tag reads it as a
 * commonName. These tests assert the strict behaviour.
 */

private const val SPOOFED_ATV = "300c" + "1303550403" + "0c05416c696365" // SEQUENCE { PrintableString 55 04 03, UTF8String "Alice" }
private const val GENUINE_ATV = "300c" + "0603550403" + "0c05416c696365" // SEQUENCE { OID 2.5.4.3, UTF8String "Alice" }
private const val SPOOFED_NAME = "3010" + "310e" + SPOOFED_ATV // SEQUENCE { SET { spoofed ATV } }

private fun decodeOrNull(decode: () -> Any?): Any? = try {
    decode()
} catch (_: SerializationException) {
    null
} catch (_: Asn1Exception) {
    null
}

private fun shouldRejectTag(decode: () -> Any?) {
    val decoded = decodeOrNull(decode) ?: return
    throw AssertionError("accepted the wrong tag and decoded it as: $decoded")
}

val X500TagConfusionTest by matrixSuite {

    "A PrintableString in the attribute type position" - {
        "is rejected in an AttributeTypeAndValue" {
            shouldRejectTag { DER.decodeFromByteArray<X500AttributeTypeAndValue>(SPOOFED_ATV.hexToByteArray()) }
        }
        "is rejected in a Name" {
            shouldRejectTag { DER.decodeFromByteArray<X500Name>(SPOOFED_NAME.hexToByteArray()) }
        }
        "never equals the genuine commonName" {
            val genuine = X500AttributeTypeAndValue.CommonName(Asn1String.UTF8("Alice"))
            DER.decodeFromByteArray<X500AttributeTypeAndValue>(GENUINE_ATV.hexToByteArray()) // sanity: the genuine encoding decodes
            decodeOrNull { DER.decodeFromByteArray<X500AttributeTypeAndValue>(SPOOFED_ATV.hexToByteArray()) } shouldNotBe genuine
        }
    }

    // Control: X509AlgorithmIdentifier reads its OID through readOid(), which checks the tag, and passes today.
    "A PrintableString in the algorithm OID position is rejected" {
        val spoofed = Asn1Element.parse("300b13092a864886f70d01010b".hexToByteArray()).asSequence() // sha256WithRSAEncryption content
        shouldThrowAny { X509AlgorithmIdentifier(spoofed) }
    }
}
