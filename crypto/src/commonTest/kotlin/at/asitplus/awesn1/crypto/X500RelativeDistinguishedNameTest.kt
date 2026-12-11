package at.asitplus.awesn1.crypto

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.awesn1.crypto.pki.X500Name
import at.asitplus.awesn1.crypto.pki.X500RelativeDistinguishedName
import at.asitplus.awesn1.serialization.DER
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

private const val CN_A = "3008" + "0603550403" + "0c0161" // SEQUENCE { OID 2.5.4.3 (commonName), UTF8String "a" }
private const val O_B = "3008" + "060355040a" + "0c0162" // SEQUENCE { OID 2.5.4.10 (organizationName), UTF8String "b" }

private val cnA = X500AttributeTypeAndValue.CommonName("a")
private val oB = X500AttributeTypeAndValue.Organization("b")

private class Rdn(val description: String, val hex: String, val wireOrder: List<X500AttributeTypeAndValue>) {
    val der get() = hex.hexToByteArray()
    override fun toString() = description
}

private val canonical = Rdn("CN=a+O=b in DER order", "3114$CN_A$O_B", listOf(cnA, oB))
private val nonDer = listOf(
    Rdn("CN=a+O=b out of DER order", "3114$O_B$CN_A", listOf(oB, cnA)),
    Rdn("CN=a twice", "3114$CN_A$CN_A", listOf(cnA, cnA)),
)

val X500RelativeDistinguishedNameTest by matrixSuite {

    val programmatic = X500RelativeDistinguishedName(setOf(oB, cnA))

    "an RDN created from a set encodes as a SET in DER order" {
        DER.encodeToByteArray(programmatic) shouldBe canonical.der
    }

    "a decoded DER RDN equals the same RDN created from a set" {
        DER.decodeFromByteArray<X500RelativeDistinguishedName>(canonical.der) shouldBe programmatic
    }

    "RDNs that are not DER" - {
        data("rdn", nonDer, nameFn = { it.description }) - { rdn ->
            val decoded = DER.decodeFromByteArray<X500RelativeDistinguishedName>(rdn.der)

            "re-encode unchanged" { DER.encodeToByteArray(decoded) shouldBe rdn.der }
            "keep their wire order and duplicates" {
                decoded.attrsAndValues.toList() shouldContainExactly rdn.wireOrder
            }
            "do not equal the DER form" { decoded shouldNotBe programmatic }
            "re-encode unchanged inside a name" {
                val nameDer = "3016".hexToByteArray() + rdn.der
                DER.encodeToByteArray(DER.decodeFromByteArray<X500Name>(nameDer)) shouldBe nameDer
            }
        }
    }

    "toValidatedSet rejects a duplicate attribute" {
        val decoded = DER.decodeFromByteArray<X500RelativeDistinguishedName>(nonDer[1].der)
        shouldThrow<Asn1Exception> { decoded.attrsAndValues.toValidatedSet() }
    }
}
