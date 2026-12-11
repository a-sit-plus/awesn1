// SPDX-FileCopyrightText: Copyright (c) A-SIT Plus GmbH
// SPDX-License-Identifier: Apache-2.0

package at.asitplus.awesn1.crypto.pki

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.Identifiable
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.serialization.LenientSet
import kotlinx.serialization.Serializable
import kotlin.jvm.JvmInline

/**
 * As per [RFC5280](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.4):
 * ```
 *    RelativeDistinguishedName ::=
 *      SET SIZE (1..MAX) OF AttributeTypeAndValue
 * ```
 *
 * [attrsAndValues] is a [LenientSet]. A decoded RDN that is not valid DER (attributes out of canonical order, or
 * the same attribute twice) keeps its wire order and its duplicates, so it re-encodes to the bytes it was decoded
 * from, and a signature over them still verifies. An RDN created from a [Set] has set semantics and is encoded in
 * canonical DER order. **Do not assume any particular order.** [LenientSet.toValidatedSet] rejects duplicates.
 */
@Serializable
@JvmInline
value class X500RelativeDistinguishedName internal constructor(val attrsAndValues: LenientSet<X500AttributeTypeAndValue>) {
    constructor(attrsAndValues: Set<X500AttributeTypeAndValue>) : this(LenientSet(attrsAndValues))
    constructor(singleItem: X500AttributeTypeAndValue) : this(setOf(singleItem))
}

/**
 *
 * As per [RFC5280](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.4):
 * ```
 *    AttributeTypeAndValue ::= SEQUENCE {
 *      type     AttributeType,
 *      value    AttributeValue }
 *
 *    AttributeType ::= OBJECT IDENTIFIER
 *
 *    AttributeValue ::= ANY -- DEFINED BY AttributeType
 *
 *    DirectoryString ::= CHOICE {
 *          teletexString           TeletexString (SIZE (1..MAX)),
 *          printableString         PrintableString (SIZE (1..MAX)),
 *          universalString         UniversalString (SIZE (1..MAX)),
 *          utf8String              UTF8String (SIZE (1..MAX)),
 *          bmpString               BMPString (SIZE (1..MAX)) }
 *  ```
 *
 *  The Name describes a hierarchical name composed of attribute types, such
 *  as "country name", and corresponding values, such as "US".  The type of
 *  the component `AttributeValue` is determined by the `AttributeType`; in
 *  general it will be a `DirectoryString`.
 *
 */
@ConsistentCopyVisibility
@Serializable
data class X500AttributeTypeAndValue(
    override val oid: ObjectIdentifier,
    val value: Asn1Element,
) : Identifiable {
    constructor(oid: ObjectIdentifier, str: Asn1String) : this(
        oid,
        str.encodeToTlv(),
    )

    override fun toString(): String =
        "X500AttributeTypeAndValue(" +
                "oid=$oid, " +
                "value=$value" +
                ")"

    @Suppress("FunctionName")
    companion object {
        //because we don't want to depend on KnownOIDs
        val COMMON_NAME_OID = ObjectIdentifier("2.5.4.3")
        val COUNTRY_OID = ObjectIdentifier("2.5.4.6")
        val ORGANIZATION_OID = ObjectIdentifier("2.5.4.10")
        val ORGANIZATIONAL_UNIT_OID = ObjectIdentifier("2.5.4.11")

        fun CommonName(value: Asn1String) = X500AttributeTypeAndValue(COMMON_NAME_OID, value)
        fun CommonName(value: String) = X500AttributeTypeAndValue(COMMON_NAME_OID, Asn1String.UTF8(value))
        fun Country(value: Asn1String) = X500AttributeTypeAndValue(COUNTRY_OID, value)
        fun Country(value: String) = X500AttributeTypeAndValue(COUNTRY_OID, Asn1String.Printable(value))
        fun Organization(value: Asn1String) = X500AttributeTypeAndValue(ORGANIZATION_OID, value)
        fun Organization(value: String) = X500AttributeTypeAndValue(ORGANIZATION_OID, Asn1String.UTF8(value))
        fun OrganizationalUnit(value: Asn1String) = X500AttributeTypeAndValue(ORGANIZATIONAL_UNIT_OID, value)
        fun OrganizationalUnit(value: String) = X500AttributeTypeAndValue(ORGANIZATIONAL_UNIT_OID, Asn1String.UTF8(value))
    }
}
