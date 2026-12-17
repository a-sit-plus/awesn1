// SPDX-FileCopyrightText: Copyright (c) A-SIT Plus GmbH
// SPDX-License-Identifier: Apache-2.0

package at.asitplus.awesn1.crypto

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.Pkcs10CertificationRequestInfo
import at.asitplus.awesn1.crypto.pki.Pkcs10CsrAttribute
import at.asitplus.awesn1.crypto.pki.X500Name
import at.asitplus.awesn1.crypto.pki.X509Certificate
import at.asitplus.awesn1.crypto.pki.X509GeneralNames.Companion.findSubjectAltNames
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.serialization.DER
import at.asitplus.awesn1.serialization.decodeFromDer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.withClue
import io.kotest.matchers.longs.shouldBeLessThanOrEqual
import io.kotest.matchers.shouldBe
import java.lang.management.ManagementFactory

/*
 * Hash flooding through LenientSet, on the real crypto types (JVM only: it measures CPU time).
 *
 * awesn1's value types hash with a fixed polynomial over their content bytes, like String, BouncyCastle and the JCA
 * types do. That is fine as long as decoding does not put attacker-controlled members into a hash set. LenientSet does
 * (`deserialize`, `hashCode`, `equals`, `toValidatedSet`), and it sits under every X.500 name and every CSR attribute.
 * With 20 000 colliding members, decoding one certificate of about 360 KB costs some 40 s of CPU instead of 0.3 s,
 * before any signature is checked. The JDK and BouncyCastle parse such inputs in milliseconds (see
 * findings/hash-collision-dos/).
 *
 * Each test runs a colliding input against a control of the same size and member count whose hashes spread, and
 * requires the colliding run to cost at most 4 × the control + 250 ms of CPU on the current thread. Today the factor
 * is between 60 and 2 000. The tests FAIL until LenientSet stops hashing decoded members; afterwards both runs cost
 * about the same. The premise test passes today and checks that the inputs really collide. Every run prints its
 * timings, so a passing run shows the margin as well.
 */

private const val N = 20_000

/**
 * The i-th of 8⁶ distinct 7-byte strings with one polynomial hash (h = 31·h + b over signed bytes). With
 * t_0 = t_7 = 0, t_1..t_6 in -4..3 and c_j = 31·t_j − t_(j+1), Σ c_j·31^(6−j) telescopes to 0. Equal-length TLVs
 * with the same tag and these contents therefore share one Asn1Element.hashCode.
 */
private fun colliding(i: Int): ByteArray {
    val t = IntArray(8)
    for (k in 0 until 6) t[k + 1] = ((i shr (3 * k)) and 7) - 4
    return ByteArray(7) { j -> (31 * t[j] - t[j + 1]).toByte() }
}

/** As [colliding], with t_6 in 0..3: the last byte stays below 0x80 and 0x80 never occurs, so each is a valid OID. */
private fun collidingOid(i: Int): ByteArray {
    val t = IntArray(8)
    for (k in 0 until 5) t[k + 1] = ((i shr (3 * k)) and 7) - 4
    t[6] = (i shr 15) and 3
    return ByteArray(7) { j -> (31 * t[j] - t[j + 1]).toByte() }
}

/** Distinct 7-byte strings with spread-out hashes. */
private fun control(i: Int): ByteArray =
    ByteArray(7).also { java.util.Random(i.toLong()).nextBytes(it); it[0] = 1; it[1] = (i shr 16).toByte(); it[2] = (i shr 8).toByte(); it[3] = i.toByte() }

/** Distinct valid 7-byte OIDs with spread-out hashes. */
private fun controlOid(i: Int): ByteArray = byteArrayOf(
    0x2A, 0x03, 0x04, (0x81 + ((i shr 14) and 0x7F)).toByte(), (0x80 or ((i shr 7) and 0x7F)).toByte(), (i and 0x7F).toByte(), 0x05
)

private fun tlv(tag: Int, vararg content: ByteArray): ByteArray {
    val length = content.sumOf { it.size }
    val encodedLength = when {
        length < 0x80 -> byteArrayOf(length.toByte())
        length < 0x100 -> byteArrayOf(0x81.toByte(), length.toByte())
        length < 0x10000 -> byteArrayOf(0x82.toByte(), (length shr 8).toByte(), length.toByte())
        else -> byteArrayOf(0x83.toByte(), (length shr 16).toByte(), (length shr 8).toByte(), length.toByte())
    }
    val out = java.io.ByteArrayOutputStream(length + 6)
    out.write(tag); out.write(encodedLength); content.forEach { out.write(it) }
    return out.toByteArray()
}

/** Members sorted into DER SET OF order, so every input is valid DER and takes the canonical path. */
private fun derSetOf(members: List<ByteArray>) =
    tlv(0x31, *members.sortedWith { a, b -> java.util.Arrays.compareUnsigned(a, b) }.toTypedArray())

private val CN = byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03)
private val FIXED_VALUE = tlv(0x0C, "x".toByteArray())
private val ECDSA_WITH_SHA256 = tlv(0x30, byteArrayOf(0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02))
private val SPKI = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair().public.encoded

/** One attribute, `SET OF` values: the shape of a CSR attribute carrying attestation data. */
private fun csrAttribute(values: (Int) -> ByteArray) = tlv(0x30, CN, derSetOf((0 until N).map { tlv(0x04, values(it)) }))

/** CertificationRequestInfo whose attributes differ only in their type; each has the same single value. */
private fun csrInfo(types: (Int) -> ByteArray) = tlv(
    0x30, byteArrayOf(0x02, 0x01, 0x00), tlv(0x30), SPKI,
    tlv(0xA0, *(0 until N).map { tlv(0x30, tlv(0x06, types(it)), tlv(0x31, FIXED_VALUE)) }
        .sortedWith { a, b -> java.util.Arrays.compareUnsigned(a, b) }.toTypedArray())
)

/** A Name with one RDN of N CN attributes. */
private fun nameWithValues(values: (Int) -> ByteArray) = tlv(0x30, derSetOf((0 until N).map { tlv(0x30, CN, tlv(0x04, values(it))) }))

/** A Name with one RDN of N attributes that differ only in their type. */
private fun nameWithTypes(types: (Int) -> ByteArray) = tlv(0x30, derSetOf((0 until N).map { tlv(0x30, tlv(0x06, types(it)), FIXED_VALUE) }))

/** A v3 certificate with the given issuer and extensions. Its signature is junk; decoding does not check it. */
private fun certificate(issuer: ByteArray, vararg extensions: ByteArray): ByteArray {
    val validity = tlv(0x30, tlv(0x17, "250101000000Z".toByteArray()), tlv(0x17, "350101000000Z".toByteArray()))
    val subject = tlv(0x30, tlv(0x31, tlv(0x30, CN, tlv(0x0C, "s".toByteArray()))))
    val extensionsField = if (extensions.isEmpty()) byteArrayOf() else tlv(0xA3, tlv(0x30, *extensions))
    val tbs = tlv(
        0x30, tlv(0xA0, byteArrayOf(0x02, 0x01, 0x02)), byteArrayOf(0x02, 0x01, 0x01), ECDSA_WITH_SHA256,
        issuer, validity, subject, SPKI, extensionsField,
    )
    return tlv(0x30, tbs, ECDSA_WITH_SHA256, byteArrayOf(0x03, 0x02, 0x00, 0x00))
}

private val SMALL_ISSUER = tlv(0x30, tlv(0x31, tlv(0x30, CN, tlv(0x0C, "i".toByteArray()))))

/** subjectAltName with one directoryName ([4], explicit) holding [name]. */
private fun subjectAltName(name: ByteArray) =
    tlv(0x30, byteArrayOf(0x06, 0x03, 0x55, 0x1D, 0x11), tlv(0x04, tlv(0x30, tlv(0xA4, name))))

private val threads = ManagementFactory.getThreadMXBean()

/** CPU time of [block] on the current thread. [block] does not suspend, so the thread cannot change underneath. */
private fun cpuMillis(block: () -> Unit): Long {
    val start = threads.currentThreadCpuTime
    block()
    return (threads.currentThreadCpuTime - start) / 1_000_000
}

private fun shouldNotBlowUp(what: String, control: () -> Unit, colliding: () -> Unit) {
    repeat(3) { control() } // JIT warm-up on the code path both runs share
    val controlMs = cpuMillis(control)
    val collidingMs = cpuMillis(colliding)
    val budgetMs = 4 * controlMs + 250
    val report = "$what: colliding input took $collidingMs ms of CPU, control of the same size $controlMs ms (budget $budgetMs ms)"
    println(report)
    withClue(report) {
        collidingMs shouldBeLessThanOrEqual budgetMs
    }
}

val HashCollisionHardeningTest by matrixSuite {

    "premise: the generated members are distinct and share one hash" {
        val values = (0 until 1_000).map { tlv(0x04, colliding(it)) }
        values.map { it.contentToString() }.distinct().size shouldBe values.size
        values.map { Asn1Element.parse(it).hashCode() }.distinct().size shouldBe 1

        val oids = (0 until 1_000).map { ObjectIdentifier.decodeFromAsn1ContentBytes(collidingOid(it)) }
        oids.distinct().size shouldBe oids.size
        oids.map { it.hashCode() }.distinct().size shouldBe 1
    }

    "CSR attributes" - {
        "decoding an attribute with colliding values" {
            val control = csrAttribute(::control); val colliding = csrAttribute(::colliding)
            shouldNotBlowUp(
                "Pkcs10CsrAttribute",
                { DER.decodeFromDer<Pkcs10CsrAttribute>(control) },
                { DER.decodeFromDer<Pkcs10CsrAttribute>(colliding) },
            )
        }

        "reading the values of a decoded attribute" {
            val control = DER.decodeFromDer<Pkcs10CsrAttribute>(csrAttribute(::control))
            val colliding = DER.decodeFromDer<Pkcs10CsrAttribute>(csrAttribute(::colliding))
            shouldNotBlowUp("Pkcs10CsrAttribute.value", { control.value }, { colliding.value })
        }

        "decoding a CertificationRequestInfo whose attributes have colliding types" {
            val control = csrInfo(::controlOid); val colliding = csrInfo(::collidingOid)
            shouldNotBlowUp(
                "Pkcs10CertificationRequestInfo",
                { DER.decodeFromDer<Pkcs10CertificationRequestInfo>(control) },
                { DER.decodeFromDer<Pkcs10CertificationRequestInfo>(colliding) },
            )
        }

        "reading the attributes of a decoded CertificationRequestInfo" {
            val control = DER.decodeFromDer<Pkcs10CertificationRequestInfo>(csrInfo(::controlOid))
            val colliding = DER.decodeFromDer<Pkcs10CertificationRequestInfo>(csrInfo(::collidingOid))
            shouldNotBlowUp("Pkcs10CertificationRequestInfo.attributes", { control.attributes }, { colliding.attributes })
        }
    }

    "names" - {
        "decoding a name with colliding values" {
            val control = nameWithValues(::control); val colliding = nameWithValues(::colliding)
            shouldNotBlowUp(
                "X500Name, colliding values",
                { DER.decodeFromDer<X500Name>(control) },
                { DER.decodeFromDer<X500Name>(colliding) },
            )
        }

        "decoding a name with colliding attribute types" {
            val control = nameWithTypes(::controlOid); val colliding = nameWithTypes(::collidingOid)
            shouldNotBlowUp(
                "X500Name, colliding attribute types",
                { DER.decodeFromDer<X500Name>(control) },
                { DER.decodeFromDer<X500Name>(colliding) },
            )
        }
    }

    "certificates" - {
        "decoding a certificate whose issuer has colliding values, before any signature check" {
            val control = certificate(nameWithValues(::control)); val colliding = certificate(nameWithValues(::colliding))
            shouldNotBlowUp(
                "X509Certificate",
                { DER.decodeFromDer<X509Certificate>(control) },
                { DER.decodeFromDer<X509Certificate>(colliding) },
            )
        }

        "hashCode and equals of decoded certificates" {
            val controlBytes = certificate(nameWithValues(::control))
            val collidingBytes = certificate(nameWithValues(::colliding))
            val (controlA, controlB) = List(2) { DER.decodeFromDer<X509Certificate>(controlBytes) }
            val (collidingA, collidingB) = List(2) { DER.decodeFromDer<X509Certificate>(collidingBytes) }
            shouldNotBlowUp(
                "X509Certificate.hashCode and equals",
                { controlA.hashCode(); check(controlA == controlB) },
                { collidingA.hashCode(); check(collidingA == collidingB) },
            )
        }

        "reading a subjectAltName directory name with colliding values" {
            val control = DER.decodeFromDer<X509Certificate>(certificate(SMALL_ISSUER, subjectAltName(nameWithValues(::control))))
            val colliding = DER.decodeFromDer<X509Certificate>(certificate(SMALL_ISSUER, subjectAltName(nameWithValues(::colliding))))
            shouldNotBlowUp(
                "findSubjectAltNames, directoryName",
                { control.findSubjectAltNames()!!.directoryNames.single() },
                { colliding.findSubjectAltNames()!!.directoryNames.single() },
            )
        }
    }
}
