/*
 * ftcastle.c: unit tests for the Feitian Castle layout parsers
 *
 * Copyright (C) 2026 OpenVNPKI contributors
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * All test data is synthetic. Nothing here was read from a real token.
 */

#include "torture.h"
#include "libopensc/ftcastle-parse.h"
#include "ftcastle-fixture.h"

#include <openssl/x509.h>

/* ---------- builders for synthetic token data ---------- */

#define TABLE_LEN 1500	/* size of EF 6F01 on the observed token */

struct buf {
	unsigned char data[8192];
	size_t len;
};

static void
put_dir_entry(unsigned char *table, size_t slot, unsigned int fid,
		const char *folder, const char *name, unsigned char type,
		unsigned int alloc, unsigned int used)
{
	unsigned char *e = table + slot * FTCASTLE_DIR_ENTRY_LEN;

	memset(e, 0, FTCASTLE_DIR_ENTRY_LEN);
	e[0] = fid & 0xff;
	e[1] = (fid >> 8) & 0xff;
	memcpy(e + 2, folder, strlen(folder));
	memcpy(e + 12, name, strlen(name));
	e[24] = 0x00;
	e[25] = type;
	e[26] = alloc & 0xff;
	e[27] = (alloc >> 8) & 0xff;
	e[28] = used & 0xff;
	e[29] = (used >> 8) & 0xff;
}

/* The same shape as the table on the observed token (names and sizes
 * only; the sizes of the pkcs11 files are made up). */
static void
build_good_table(unsigned char *table)
{
	memset(table, 0, TABLE_LEN);
	put_dir_entry(table, 0, 0xFFFF, "mscp", "", 0, 0, 0);
	put_dir_entry(table, 1, 0xFFFF, "pkcs11", "", 0, 0, 0);
	put_dir_entry(table, 2, 0xFFFF, "internal", "", 0, 0, 0);
	put_dir_entry(table, 3, 0xFFFF, "tkinfdir", "", 0, 0, 0);
	/* the cmapfile entry really has "used" > "allocated" */
	put_dir_entry(table, 4, 0x2400, "mscp", "cmapfile", 0xD0, 0x0056, 0x0C00);
	put_dir_entry(table, 5, 0x2420, "internal", "containermap", 0xD0, 1024, 1024);
	put_dir_entry(table, 6, 0x2440, "tkinfdir", "tokeninfo", 0xDB, 40, 40);
	put_dir_entry(table, 7, 0x2460, "", "cardid", 0x93, 16, 16);
	put_dir_entry(table, 8, 0x2480, "pkcs11", "pubk0001", 0xD0, 300, 300);
	put_dir_entry(table, 9, 0x24A0, "pkcs11", "prvk0001", 0xD0, 310, 310);
	put_dir_entry(table, 10, 0x24C0, "pkcs11", "cert0001", 0xD0, 1200, 1100);
}

static void
put_u32(struct buf *b, uint32_t v)
{
	assert_true(b->len + 4 <= sizeof(b->data));
	b->data[b->len++] = v & 0xff;
	b->data[b->len++] = (v >> 8) & 0xff;
	b->data[b->len++] = (v >> 16) & 0xff;
	b->data[b->len++] = (v >> 24) & 0xff;
}

static void
put_attr(struct buf *b, uint32_t type, const void *value, size_t len)
{
	put_u32(b, type);
	put_u32(b, (uint32_t)len);
	assert_true(b->len + len <= sizeof(b->data));
	if (len)
		memcpy(b->data + b->len, value, len);
	b->len += len;
}

static void
put_attr_u32(struct buf *b, uint32_t type, uint32_t v)
{
	unsigned char le[4] = { v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff };
	put_attr(b, type, le, 4);
}

static void
put_attr_bool(struct buf *b, uint32_t type, unsigned char v)
{
	put_attr(b, type, &v, 1);
}

static const char fixture_id[] = "{0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0}";	/* 38 bytes */
static const char fixture_label[] = "Synthetic Castle cert";

/* Attribute order and set copied from the observed cert0001 file. */
static void
build_cert_object(struct buf *b)
{
	static const unsigned char serial[] = { 0x02, 0x05, 0x01, 0x23, 0x45, 0x67, 0x89 };
	static const unsigned char name[] = { 0x30, 0x00 };

	b->len = 0;
	put_attr_u32(b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_CERTIFICATE);
	put_attr_bool(b, 0x001, 1);				/* CKA_TOKEN */
	put_attr_bool(b, FTCASTLE_CKA_PRIVATE, 0);
	put_attr(b, FTCASTLE_CKA_LABEL, fixture_label, strlen(fixture_label));
	put_attr(b, FTCASTLE_CKA_VALUE, ftcastle_fixture_cert_der, sizeof(ftcastle_fixture_cert_der));
	put_attr_u32(b, FTCASTLE_CKA_CERTIFICATE_TYPE, FTCASTLE_CKC_X_509);
	put_attr(b, 0x081, name, sizeof(name));			/* CKA_ISSUER */
	put_attr(b, 0x082, serial, sizeof(serial));		/* CKA_SERIAL_NUMBER */
	put_attr_bool(b, 0x086, 1);				/* CKA_TRUSTED */
	put_attr_u32(b, FTCASTLE_CKA_CERTIFICATE_CATEGORY, 0);
	put_attr(b, 0x101, name, sizeof(name));			/* CKA_SUBJECT */
	put_attr(b, FTCASTLE_CKA_ID, fixture_id, strlen(fixture_id));
	put_attr_bool(b, 0x170, 1);				/* CKA_MODIFIABLE */
	put_attr_bool(b, 0x171, 1);
	put_attr_bool(b, 0x172, 1);
}

static void
build_pubkey_object(struct buf *b)
{
	unsigned char modulus[256];

	memset(modulus, 0xA5, sizeof(modulus));
	b->len = 0;
	put_attr_u32(b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_PUBLIC_KEY);
	put_attr_bool(b, 0x001, 1);
	put_attr_bool(b, FTCASTLE_CKA_PRIVATE, 0);
	put_attr_u32(b, 0x100, 0);				/* CKA_KEY_TYPE = RSA */
	put_attr(b, FTCASTLE_CKA_ID, fixture_id, strlen(fixture_id));
	put_attr(b, 0x120, modulus, sizeof(modulus));		/* CKA_MODULUS */
	put_attr_u32(b, 0x121, 2048);				/* CKA_MODULUS_BITS */
	put_attr(b, 0x122, "\x01\x00\x01", 3);			/* CKA_PUBLIC_EXPONENT */
	put_attr_u32(b, 0x80000100, 0x8000);
}

static void
build_prvkey_object(struct buf *b)
{
	b->len = 0;
	put_attr_u32(b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_PRIVATE_KEY);
	put_attr_bool(b, FTCASTLE_CKA_PRIVATE, 1);
	put_attr_u32(b, 0x100, 0);
	put_attr(b, FTCASTLE_CKA_ID, fixture_id, strlen(fixture_id));
	put_attr_bool(b, 0x103, 1);				/* CKA_SENSITIVE */
	put_attr_u32(b, 0x80000100, 0xA020);
}

/* ---------- directory table ---------- */

static void
test_dir_good(void **state)
{
	unsigned char table[TABLE_LEN];
	struct ftcastle_dir dir;
	size_t i, pkcs11 = 0;

	build_good_table(table);
	assert_int_equal(ftcastle_parse_dir(table, sizeof(table), &dir), FTCASTLE_OK);
	assert_int_equal(dir.count, 11);
	assert_int_equal(dir.skipped, 0);

	assert_true(dir.entries[1].is_folder);
	assert_int_equal(dir.entries[1].fid, 0xFFFF);
	assert_string_equal(dir.entries[1].folder, "pkcs11");
	assert_string_equal(dir.entries[1].name, "");

	assert_false(dir.entries[4].is_folder);
	assert_int_equal(dir.entries[4].fid, 0x2400);
	assert_int_equal(dir.entries[4].alloc_size, 0x56);
	assert_int_equal(dir.entries[4].used_size, 0x0C00);

	assert_string_equal(dir.entries[5].name, "containermap");	/* 12 chars, no NUL in table */
	assert_string_equal(dir.entries[7].folder, "");
	assert_string_equal(dir.entries[7].name, "cardid");
	assert_int_equal(dir.entries[7].type, 0x93);

	assert_int_equal(dir.entries[10].fid, 0x24C0);
	assert_string_equal(dir.entries[10].folder, "pkcs11");
	assert_string_equal(dir.entries[10].name, "cert0001");
	assert_int_equal(dir.entries[10].type, 0xD0);
	assert_int_equal(dir.entries[10].alloc_size, 1200);
	assert_int_equal(dir.entries[10].used_size, 1100);

	for (i = 0; i < dir.count; i++)
		if (ftcastle_entry_is_pkcs11_object(&dir.entries[i]))
			pkcs11++;
	assert_int_equal(pkcs11, 3);	/* the pkcs11 folder entry itself is not an object */
}

static void
test_dir_no_pkcs11_entries(void **state)
{
	unsigned char table[TABLE_LEN];
	struct ftcastle_dir dir;
	size_t i;

	memset(table, 0, sizeof(table));
	put_dir_entry(table, 0, 0xFFFF, "mscp", "", 0, 0, 0);
	put_dir_entry(table, 1, 0x2400, "mscp", "cmapfile", 0xD0, 86, 86);
	put_dir_entry(table, 2, 0x2460, "", "cardid", 0x93, 16, 16);

	assert_int_equal(ftcastle_parse_dir(table, sizeof(table), &dir), FTCASTLE_OK);
	assert_int_equal(dir.count, 3);
	for (i = 0; i < dir.count; i++)
		assert_false(ftcastle_entry_is_pkcs11_object(&dir.entries[i]));
}

static void
test_dir_empty_or_short(void **state)
{
	unsigned char table[TABLE_LEN];
	struct ftcastle_dir dir;

	memset(table, 0, sizeof(table));
	assert_int_equal(ftcastle_parse_dir(table, sizeof(table), &dir), FTCASTLE_ERR_NO_ENTRIES);
	assert_int_equal(dir.count, 0);

	build_good_table(table);
	assert_int_equal(ftcastle_parse_dir(table, FTCASTLE_DIR_ENTRY_LEN - 1, &dir), FTCASTLE_ERR_NO_ENTRIES);
	assert_int_equal(dir.count, 0);
	assert_int_equal(dir.skipped, 1);
	assert_int_equal(ftcastle_parse_dir(table, 0, &dir), FTCASTLE_ERR_NO_ENTRIES);

	assert_int_equal(ftcastle_parse_dir(NULL, 10, &dir), FTCASTLE_ERR_ARGS);
	assert_int_equal(ftcastle_parse_dir(table, sizeof(table), NULL), FTCASTLE_ERR_ARGS);
}

static void
test_dir_truncated_entry(void **state)
{
	unsigned char table[TABLE_LEN];
	struct ftcastle_dir dir;

	build_good_table(table);
	/* cut inside the last (cert0001) entry */
	assert_int_equal(ftcastle_parse_dir(table, 10 * FTCASTLE_DIR_ENTRY_LEN + 17, &dir), FTCASTLE_OK);
	assert_int_equal(dir.count, 10);
	assert_int_equal(dir.skipped, 1);

	/* a zero tail is just unused space */
	assert_int_equal(ftcastle_parse_dir(table, 11 * FTCASTLE_DIR_ENTRY_LEN + 17, &dir), FTCASTLE_OK);
	assert_int_equal(dir.count, 11);
	assert_int_equal(dir.skipped, 0);
}

static void
test_dir_malformed_entries(void **state)
{
	unsigned char table[TABLE_LEN];
	struct ftcastle_dir dir;

	memset(table, 0, sizeof(table));
	put_dir_entry(table, 0, 0x2480, "pkcs11", "pubk0001", 0xD0, 300, 300);
	/* control character in the name */
	put_dir_entry(table, 1, 0x24A0, "pkcs11", "prvk\x01" "001", 0xD0, 300, 300);
	/* garbage after the terminating NUL of the folder */
	put_dir_entry(table, 2, 0x24C0, "pkcs11", "cert0001", 0xD0, 300, 300);
	table[2 * FTCASTLE_DIR_ENTRY_LEN + 2 + 8] = 'X';
	/* folder entry that also has a file name */
	put_dir_entry(table, 3, 0xFFFF, "pkcs11", "oops", 0, 0, 0);
	/* file entry without a name */
	put_dir_entry(table, 4, 0x24E0, "pkcs11", "", 0xD0, 300, 300);
	/* folder entry without a folder name */
	put_dir_entry(table, 5, 0xFFFF, "", "", 0xD0, 0, 0);
	/* FID 0000 is not a file */
	put_dir_entry(table, 6, 0x0000, "pkcs11", "cert0002", 0xD0, 300, 300);
	/* non-ASCII byte */
	put_dir_entry(table, 7, 0x2500, "pkcs11", "cert\xC3\xA9", 0xD0, 300, 300);
	/* a good one after the bad ones is still found */
	put_dir_entry(table, 8, 0x2520, "pkcs11", "cert0003", 0xD0, 300, 300);

	assert_int_equal(ftcastle_parse_dir(table, sizeof(table), &dir), FTCASTLE_OK);
	assert_int_equal(dir.count, 2);
	assert_int_equal(dir.skipped, 7);
	assert_int_equal(dir.entries[0].fid, 0x2480);
	assert_int_equal(dir.entries[1].fid, 0x2520);
}

static void
test_dir_all_ff(void **state)
{
	unsigned char table[TABLE_LEN];
	struct ftcastle_dir dir;

	memset(table, 0xFF, sizeof(table));
	assert_int_equal(ftcastle_parse_dir(table, sizeof(table), &dir), FTCASTLE_ERR_NO_ENTRIES);
	assert_int_equal(dir.count, 0);
	assert_int_equal(dir.skipped, TABLE_LEN / FTCASTLE_DIR_ENTRY_LEN);
}

static void
test_dir_too_many_entries(void **state)
{
	unsigned char table[(FTCASTLE_DIR_MAX_ENTRIES + 5) * FTCASTLE_DIR_ENTRY_LEN];
	struct ftcastle_dir dir;
	size_t i;

	for (i = 0; i < FTCASTLE_DIR_MAX_ENTRIES + 5; i++)
		put_dir_entry(table, i, 0x3000 + (unsigned int)i, "pkcs11", "cert", 0xD0, 10, 10);
	assert_int_equal(ftcastle_parse_dir(table, sizeof(table), &dir), FTCASTLE_OK);
	assert_int_equal(dir.count, FTCASTLE_DIR_MAX_ENTRIES);
	assert_int_equal(dir.skipped, 5);
}

/* ---------- object files ---------- */

static void
test_obj_good_cert(void **state)
{
	struct buf b;
	struct ftcastle_object obj;
	const unsigned char *p;
	X509 *x509;
	char cn[64];

	build_cert_object(&b);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_true(obj.has_class);
	assert_int_equal(obj.cls, FTCASTLE_CKO_CERTIFICATE);
	assert_true(obj.has_cert_type);
	assert_int_equal(obj.cert_type, FTCASTLE_CKC_X_509);
	assert_true(obj.has_cert_category);
	assert_int_equal(obj.cert_category, 0);
	assert_true(obj.has_private);
	assert_int_equal(obj.is_private, 0);
	assert_int_equal(obj.value.len, sizeof(ftcastle_fixture_cert_der));
	assert_memory_equal(obj.value.ptr, ftcastle_fixture_cert_der, sizeof(ftcastle_fixture_cert_der));
	assert_int_equal(obj.id.len, 38);
	assert_memory_equal(obj.id.ptr, fixture_id, 38);
	assert_int_equal(obj.label.len, strlen(fixture_label));
	assert_true(ftcastle_object_is_x509_cert(&obj));

	/* the value is the synthetic DER certificate, untouched */
	p = obj.value.ptr;
	x509 = d2i_X509(NULL, &p, (long)obj.value.len);
	assert_non_null(x509);
	assert_true(X509_NAME_get_text_by_NID(X509_get_subject_name(x509), NID_commonName, cn, sizeof(cn)) > 0);
	assert_string_equal(cn, "Castle Fixture Signer");
	X509_free(x509);
}

static void
test_obj_non_certificate_classes(void **state)
{
	struct buf b;
	struct ftcastle_object obj;

	build_pubkey_object(&b);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_int_equal(obj.cls, FTCASTLE_CKO_PUBLIC_KEY);
	assert_null(obj.value.ptr);
	assert_false(ftcastle_object_is_x509_cert(&obj));

	build_prvkey_object(&b);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_int_equal(obj.cls, FTCASTLE_CKO_PRIVATE_KEY);
	assert_int_equal(obj.is_private, 1);
	assert_false(ftcastle_object_is_x509_cert(&obj));

	/* a certificate that is not X.509 */
	b.len = 0;
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_CERTIFICATE);
	put_attr_u32(&b, FTCASTLE_CKA_CERTIFICATE_TYPE, 1);	/* CKC_X_509_ATTR_CERT */
	put_attr(&b, FTCASTLE_CKA_VALUE, "\x30\x00", 2);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_false(ftcastle_object_is_x509_cert(&obj));
}

static void
test_obj_missing_class(void **state)
{
	struct buf b;
	struct ftcastle_object obj;

	b.len = 0;
	put_attr_bool(&b, 0x001, 1);
	put_attr(&b, FTCASTLE_CKA_VALUE, ftcastle_fixture_cert_der, sizeof(ftcastle_fixture_cert_der));
	put_attr(&b, FTCASTLE_CKA_ID, fixture_id, strlen(fixture_id));
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_NO_CLASS);

	/* an empty file */
	assert_int_equal(ftcastle_parse_object(b.data, 0, &obj), FTCASTLE_ERR_NO_CLASS);
}

static void
test_obj_missing_or_empty_value(void **state)
{
	struct buf b;
	struct ftcastle_object obj;

	b.len = 0;
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_CERTIFICATE);
	put_attr(&b, FTCASTLE_CKA_ID, fixture_id, strlen(fixture_id));
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_NO_VALUE);

	put_attr(&b, FTCASTLE_CKA_VALUE, NULL, 0);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_NO_VALUE);
}

static void
test_obj_length_runs_past_buffer(void **state)
{
	struct buf b;
	struct ftcastle_object obj;

	build_cert_object(&b);
	/* every cut that lands inside an attribute value must be refused,
	 * never read past */
	assert_int_equal(ftcastle_parse_object(b.data, b.len - 1, &obj), FTCASTLE_ERR_OVERRUN);
	assert_int_equal(ftcastle_parse_object(b.data, 12 + 9 + 9 + 8 + 5, &obj), FTCASTLE_ERR_OVERRUN);

	/* a length one byte too long */
	b.len = 0;
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_CERTIFICATE);
	put_u32(&b, FTCASTLE_CKA_VALUE);
	put_u32(&b, 5);
	memcpy(b.data + b.len, "\x30\x02\x05\x00", 4);
	b.len += 4;
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_OVERRUN);
}

static void
test_obj_length_u32_overflow(void **state)
{
	static const uint32_t evil[] = { 0xFFFFFFFFu, 0xFFFFFFF8u, 0xFFFFFFF4u, 0x80000000u };
	struct buf b;
	struct ftcastle_object obj;
	size_t i;

	for (i = 0; i < sizeof(evil) / sizeof(evil[0]); i++) {
		b.len = 0;
		put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_CERTIFICATE);
		put_u32(&b, FTCASTLE_CKA_VALUE);
		put_u32(&b, evil[i]);
		memset(b.data + b.len, 0x30, 16);
		b.len += 16;
		assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_OVERRUN);
	}
}

static void
test_obj_truncated_header(void **state)
{
	struct buf b;
	struct ftcastle_object obj;

	build_cert_object(&b);
	/* five stray non-zero bytes: half an attribute header */
	memcpy(b.data + b.len, "\x02\x01\x00\x00\x09", 5);
	assert_int_equal(ftcastle_parse_object(b.data, b.len + 5, &obj), FTCASTLE_ERR_TRUNCATED);
}

static void
test_obj_padding(void **state)
{
	struct buf b;
	struct ftcastle_object obj;
	size_t len;

	build_cert_object(&b);
	len = b.len;

	memset(b.data + len, 0x00, 40);
	assert_int_equal(ftcastle_parse_object(b.data, len + 40, &obj), FTCASTLE_OK);
	assert_int_equal(ftcastle_parse_object(b.data, len + 5, &obj), FTCASTLE_OK);
	assert_true(ftcastle_object_is_x509_cert(&obj));

	memset(b.data + len, 0xFF, 40);
	assert_int_equal(ftcastle_parse_object(b.data, len + 40, &obj), FTCASTLE_OK);
	assert_true(ftcastle_object_is_x509_cert(&obj));
}

static void
test_obj_bad_fixed_sizes(void **state)
{
	struct buf b;
	struct ftcastle_object obj;

	b.len = 0;
	put_attr(&b, FTCASTLE_CKA_CLASS, "\x01\x00", 2);
	put_attr(&b, FTCASTLE_CKA_VALUE, "\x30\x00", 2);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_BAD_ATTR);

	b.len = 0;
	put_attr(&b, FTCASTLE_CKA_CLASS, "\x01\x00\x00\x00\x00\x00\x00\x00", 8);
	put_attr(&b, FTCASTLE_CKA_VALUE, "\x30\x00", 2);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_BAD_ATTR);

	b.len = 0;
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_CERTIFICATE);
	put_attr(&b, FTCASTLE_CKA_CERTIFICATE_TYPE, "\x00", 1);
	put_attr(&b, FTCASTLE_CKA_VALUE, "\x30\x00", 2);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_BAD_ATTR);

	b.len = 0;
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_CERTIFICATE);
	put_attr(&b, FTCASTLE_CKA_PRIVATE, "\x00\x00", 2);
	put_attr(&b, FTCASTLE_CKA_VALUE, "\x30\x00", 2);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_BAD_ATTR);
}

static void
test_obj_duplicates(void **state)
{
	struct buf b;
	struct ftcastle_object obj;

	/* a second CKA_CLASS could turn a key into a "certificate" */
	b.len = 0;
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_PRIVATE_KEY);
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_CERTIFICATE);
	put_attr(&b, FTCASTLE_CKA_VALUE, "\x30\x00", 2);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_BAD_ATTR);

	b.len = 0;
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_CERTIFICATE);
	put_attr(&b, FTCASTLE_CKA_VALUE, "\x30\x00", 2);
	put_attr(&b, FTCASTLE_CKA_VALUE, "\x30\x00", 2);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_BAD_ATTR);

	b.len = 0;
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_CERTIFICATE);
	put_attr(&b, FTCASTLE_CKA_VALUE, "\x30\x00", 2);
	put_attr(&b, FTCASTLE_CKA_ID, "a", 1);
	put_attr(&b, FTCASTLE_CKA_ID, "b", 1);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_BAD_ATTR);
}

static void
test_obj_null_args(void **state)
{
	struct buf b;
	struct ftcastle_object obj;

	build_cert_object(&b);
	assert_int_equal(ftcastle_parse_object(NULL, 10, &obj), FTCASTLE_ERR_ARGS);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, NULL), FTCASTLE_ERR_ARGS);
	assert_false(ftcastle_object_is_x509_cert(NULL));
}

/* ---------- labels ---------- */

static void
test_label_without_nul(void **state)
{
	static const unsigned char raw[] = { 'C', 'a', 's', 't', 'l', 'e' };
	struct ftcastle_bytes label = { raw, sizeof(raw) };
	char out[32];

	memset(out, 'Z', sizeof(out));
	assert_int_equal(ftcastle_copy_label(&label, out, sizeof(out)), 6);
	assert_string_equal(out, "Castle");
}

static void
test_label_with_nul_and_controls(void **state)
{
	static const unsigned char raw[] = { 'A', '\n', 'B', 0x7F, 'C', 0, 'h', 'i', 'd', 0 };
	struct ftcastle_bytes label = { raw, sizeof(raw) };
	char out[32];

	assert_int_equal(ftcastle_copy_label(&label, out, sizeof(out)), 5);
	assert_string_equal(out, "A?B?C");
}

static void
test_label_truncation_keeps_utf8(void **state)
{
	/* "Nguy" + U+1EC5 (3 bytes) + "n" */
	static const unsigned char raw[] = { 'N', 'g', 'u', 'y', 0xE1, 0xBB, 0x85, 'n' };
	struct ftcastle_bytes label = { raw, sizeof(raw) };
	char out[16];
	size_t cap;

	/* room for 4, 5 and 6 bytes: the 3-byte character must not be split */
	for (cap = 5; cap <= 7; cap++) {
		assert_int_equal(ftcastle_copy_label(&label, out, cap), 4);
		assert_string_equal(out, "Nguy");
	}
	assert_int_equal(ftcastle_copy_label(&label, out, 8), 7);
	assert_memory_equal(out, raw, 7);
	assert_int_equal(out[7], '\0');
	assert_int_equal(ftcastle_copy_label(&label, out, sizeof(out)), 8);
}

static void
test_label_absent_or_tiny_buffer(void **state)
{
	static const unsigned char raw[] = { 'x', 'y' };
	struct ftcastle_bytes none = { NULL, 0 };
	struct ftcastle_bytes label = { raw, sizeof(raw) };
	char out[4] = "abc";

	assert_int_equal(ftcastle_copy_label(&none, out, sizeof(out)), 0);
	assert_string_equal(out, "");
	strcpy(out, "abc");
	assert_int_equal(ftcastle_copy_label(&label, out, 1), 0);
	assert_string_equal(out, "");
	assert_int_equal(ftcastle_copy_label(NULL, out, sizeof(out)), 0);
	assert_int_equal(ftcastle_copy_label(&label, NULL, 4), 0);
	assert_int_equal(ftcastle_copy_label(&label, out, 0), 0);
}

/* ---------- private keys ---------- */

/* A private key description shaped like prvk0001 on the observed token.
 * The modulus is made up; no key material is on the card file anyway. */
static void
build_prkey(struct buf *b, uint32_t handle, const unsigned char *mod, size_t modlen)
{
	b->len = 0;
	put_attr_u32(b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_PRIVATE_KEY);
	put_attr_bool(b, FTCASTLE_CKA_PRIVATE, 1);
	put_attr_u32(b, FTCASTLE_CKA_KEY_TYPE, FTCASTLE_CKK_RSA);
	put_attr(b, FTCASTLE_CKA_ID, fixture_id, sizeof(fixture_id) - 1);
	put_attr_bool(b, 0x103, 1);		/* CKA_SENSITIVE */
	put_attr_bool(b, FTCASTLE_CKA_DECRYPT, 1);
	put_attr_bool(b, 0x107, 1);		/* CKA_UNWRAP */
	put_attr_bool(b, FTCASTLE_CKA_SIGN, 1);
	put_attr_bool(b, FTCASTLE_CKA_SIGN_RECOVER, 1);
	if (mod)
		put_attr(b, FTCASTLE_CKA_MODULUS, mod, modlen);
	put_attr(b, 0x122, "\x01\x00\x01", 3);	/* CKA_PUBLIC_EXPONENT */
	put_attr_bool(b, 0x162, 0);		/* CKA_EXTRACTABLE */
	if (handle)
		put_attr_u32(b, FTCASTLE_CKA_VENDOR_KEY_HANDLE, handle);
}

static void
make_modulus(unsigned char *mod, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		mod[i] = (unsigned char)(0x80 | (i * 37));
}

static void
test_prkey_good(void **state)
{
	struct buf b;
	struct ftcastle_object obj;
	unsigned char mod[256];

	make_modulus(mod, sizeof(mod));
	build_prkey(&b, 0xA020, mod, sizeof(mod));
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_true(ftcastle_object_is_rsa_private_key(&obj));
	assert_false(ftcastle_object_is_x509_cert(&obj));
	assert_int_equal(obj.vendor_handle, 0xA020);
	assert_int_equal(obj.modulus.len, 256);
	assert_int_equal(ftcastle_modulus_bits(&obj), 2048);
	assert_true(obj.has_sign && obj.sign);
	assert_true(obj.has_sign_recover && obj.sign_recover);
	assert_true(obj.has_decrypt && obj.decrypt);
	assert_int_equal(obj.id.len, sizeof(fixture_id) - 1);
	assert_memory_equal(obj.id.ptr, fixture_id, sizeof(fixture_id) - 1);
}

/* Leading zero bytes do not count towards the key size. */
static void
test_prkey_modulus_leading_zero(void **state)
{
	struct buf b;
	struct ftcastle_object obj;
	unsigned char mod[257];

	mod[0] = 0x00;
	make_modulus(mod + 1, 256);
	build_prkey(&b, 0xA040, mod, sizeof(mod));
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_true(ftcastle_object_is_rsa_private_key(&obj));
	assert_int_equal(ftcastle_modulus_bits(&obj), 2048);
}

/* Only handles 0xA020..0xA0FF survive the driver's 0xA000 | key_ref
 * round trip; anything else would address a different key or none. */
static void
test_prkey_unusable(void **state)
{
	struct buf b;
	struct ftcastle_object obj;
	unsigned char mod[256];
	static const uint32_t bad_handles[] = { 0xA120, 0x8000, 0xA010, 0xA000, 0xB020, 0x0000A0FF + 1 };
	size_t i;

	make_modulus(mod, sizeof(mod));
	for (i = 0; i < sizeof(bad_handles) / sizeof(bad_handles[0]); i++) {
		build_prkey(&b, bad_handles[i], mod, sizeof(mod));
		assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
		assert_false(ftcastle_object_is_rsa_private_key(&obj));
	}
	build_prkey(&b, 0xA0FF, mod, sizeof(mod));
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_true(ftcastle_object_is_rsa_private_key(&obj));

	/* no vendor handle */
	build_prkey(&b, 0, mod, sizeof(mod));
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_false(ftcastle_object_is_rsa_private_key(&obj));

	/* no modulus, or one of zero bytes only */
	build_prkey(&b, 0xA020, NULL, 0);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_false(ftcastle_object_is_rsa_private_key(&obj));
	memset(mod, 0, sizeof(mod));
	build_prkey(&b, 0xA020, mod, sizeof(mod));
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_false(ftcastle_object_is_rsa_private_key(&obj));
	assert_int_equal(ftcastle_modulus_bits(&obj), 0);

	/* not RSA (CKK_EC = 3) */
	make_modulus(mod, sizeof(mod));
	b.len = 0;
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_PRIVATE_KEY);
	put_attr_u32(&b, FTCASTLE_CKA_KEY_TYPE, 3);
	put_attr(&b, FTCASTLE_CKA_MODULUS, mod, sizeof(mod));
	put_attr_u32(&b, FTCASTLE_CKA_VENDOR_KEY_HANDLE, 0xA020);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_false(ftcastle_object_is_rsa_private_key(&obj));

	/* key type missing */
	b.len = 0;
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_PRIVATE_KEY);
	put_attr(&b, FTCASTLE_CKA_MODULUS, mod, sizeof(mod));
	put_attr_u32(&b, FTCASTLE_CKA_VENDOR_KEY_HANDLE, 0xA020);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_false(ftcastle_object_is_rsa_private_key(&obj));

	/* a public key with the same fields is not a private key */
	build_prkey(&b, 0xA020, mod, sizeof(mod));
	b.data[8] = FTCASTLE_CKO_PUBLIC_KEY;	/* CLASS value, first attribute */
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_OK);
	assert_false(ftcastle_object_is_rsa_private_key(&obj));
}

static void
test_prkey_bad_sizes_and_duplicates(void **state)
{
	struct buf b;
	struct ftcastle_object obj;
	unsigned char mod[256];

	make_modulus(mod, sizeof(mod));

	/* vendor handle must be 4 bytes */
	build_prkey(&b, 0, mod, sizeof(mod));
	put_attr(&b, FTCASTLE_CKA_VENDOR_KEY_HANDLE, "\x20\xA0", 2);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_BAD_ATTR);

	/* duplicate vendor handle */
	build_prkey(&b, 0xA020, mod, sizeof(mod));
	put_attr_u32(&b, FTCASTLE_CKA_VENDOR_KEY_HANDLE, 0xA040);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_BAD_ATTR);

	/* duplicate modulus */
	build_prkey(&b, 0xA020, mod, sizeof(mod));
	put_attr(&b, FTCASTLE_CKA_MODULUS, mod, sizeof(mod));
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_BAD_ATTR);

	/* key type must be 4 bytes */
	b.len = 0;
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_PRIVATE_KEY);
	put_attr(&b, FTCASTLE_CKA_KEY_TYPE, "\x00", 1);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_BAD_ATTR);

	/* booleans are one byte */
	b.len = 0;
	put_attr_u32(&b, FTCASTLE_CKA_CLASS, FTCASTLE_CKO_PRIVATE_KEY);
	put_attr(&b, FTCASTLE_CKA_SIGN, "\x01\x00", 2);
	assert_int_equal(ftcastle_parse_object(b.data, b.len, &obj), FTCASTLE_ERR_BAD_ATTR);

	/* NULL is never a private key */
	assert_false(ftcastle_object_is_rsa_private_key(NULL));
	assert_int_equal(ftcastle_modulus_bits(NULL), 0);
}

/* ---------- token info ---------- */

static void
put_tokeninfo(unsigned char *buf, size_t len, const char *label, uint32_t flags)
{
	size_t n = strlen(label);

	memset(buf, ' ', len);
	memcpy(buf, label, n < FTCASTLE_TOKENINFO_LABEL_LEN ? n : FTCASTLE_TOKENINFO_LABEL_LEN);
	if (len >= FTCASTLE_TOKENINFO_MIN_LEN) {
		buf[FTCASTLE_TOKENINFO_FLAGS_OFF] = flags & 0xff;
		buf[FTCASTLE_TOKENINFO_FLAGS_OFF + 1] = (flags >> 8) & 0xff;
		buf[FTCASTLE_TOKENINFO_FLAGS_OFF + 2] = (flags >> 16) & 0xff;
		buf[FTCASTLE_TOKENINFO_FLAGS_OFF + 3] = (flags >> 24) & 0xff;
	}
}

static void
test_tokeninfo_good(void **state)
{
	unsigned char buf[64];
	struct ftcastle_tokeninfo ti;

	/* what the vendor driver reads: a space-padded label and flags */
	put_tokeninfo(buf, sizeof(buf), "MATBAO-CA ePass2003", 0x00040d);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_string_equal(ti.label, "MATBAO-CA ePass2003");
	assert_true(ti.has_flags);
	assert_int_equal(ti.flags, 0x00040d);
}

static void
test_tokeninfo_label_rules(void **state)
{
	unsigned char buf[64];
	struct ftcastle_tokeninfo ti;
	/* "Nguyễn" */
	static const unsigned char utf8[] = { 'N', 'g', 'u', 'y', 0xE1, 0xBB, 0x85, 'n', 0 };

	/* the field ends at the first NUL; what follows is ignored */
	put_tokeninfo(buf, sizeof(buf), "AB", 0);
	buf[2] = 0;
	memcpy(buf + 3, "CD", 2);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_string_equal(ti.label, "AB");

	/* trailing spaces go, inner ones stay */
	put_tokeninfo(buf, sizeof(buf), "A B   ", 0);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_string_equal(ti.label, "A B");

	/* an all-space label is empty */
	put_tokeninfo(buf, sizeof(buf), "", 0);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_string_equal(ti.label, "");

	/* control characters become '?' */
	put_tokeninfo(buf, sizeof(buf), "A", 0);
	buf[1] = 0x0a;
	buf[2] = 0x7f;
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_string_equal(ti.label, "A??");

	/* a character cut by the end of the 32-byte field is dropped, not
	 * split: here the first two bytes of "ễ" (E1 BB 85) */
	memset(buf, 'A', FTCASTLE_TOKENINFO_LABEL_LEN - 2);
	buf[FTCASTLE_TOKENINFO_LABEL_LEN - 2] = 0xE1;
	buf[FTCASTLE_TOKENINFO_LABEL_LEN - 1] = 0xBB;
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_int_equal(strlen(ti.label), FTCASTLE_TOKENINFO_LABEL_LEN - 2);
	assert_int_equal(strspn(ti.label, "A"), FTCASTLE_TOKENINFO_LABEL_LEN - 2);

	/* only the lead byte left */
	buf[FTCASTLE_TOKENINFO_LABEL_LEN - 1] = 0xE1;
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_int_equal(strlen(ti.label), FTCASTLE_TOKENINFO_LABEL_LEN - 1);

	/* a whole character at the very end stays */
	memset(buf, 'A', FTCASTLE_TOKENINFO_LABEL_LEN - 3);
	memcpy(buf + FTCASTLE_TOKENINFO_LABEL_LEN - 3, "\xE1\xBB\x85", 3);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_int_equal(strlen(ti.label), FTCASTLE_TOKENINFO_LABEL_LEN);
	assert_memory_equal(ti.label + FTCASTLE_TOKENINFO_LABEL_LEN - 3, "\xE1\xBB\x85", 3);

	/* so does a whole one followed by padding */
	put_tokeninfo(buf, sizeof(buf), (const char *)utf8, 0);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_string_equal(ti.label, (const char *)utf8);
}

static void
test_tokeninfo_short_or_null(void **state)
{
	unsigned char buf[64];
	struct ftcastle_tokeninfo ti;

	put_tokeninfo(buf, sizeof(buf), "x", 0);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, FTCASTLE_TOKENINFO_MIN_LEN - 1, &ti),
			FTCASTLE_ERR_TRUNCATED);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, 0, &ti), FTCASTLE_ERR_TRUNCATED);
	assert_int_equal(ftcastle_parse_tokeninfo(NULL, sizeof(buf), &ti), FTCASTLE_ERR_ARGS);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), NULL), FTCASTLE_ERR_ARGS);
}

static void
test_tokeninfo_pin_flags(void **state)
{
	unsigned char buf[64];
	struct ftcastle_tokeninfo ti;
	uint32_t flags = FTCASTLE_CKF_USER_PIN_COUNT_LOW | FTCASTLE_CKF_USER_PIN_FINAL_TRY
		| FTCASTLE_CKF_USER_PIN_LOCKED | FTCASTLE_CKF_USER_PIN_TO_BE_CHANGED;

	put_tokeninfo(buf, sizeof(buf), "t", flags);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_true(ti.flags & FTCASTLE_CKF_USER_PIN_COUNT_LOW);
	assert_true(ti.flags & FTCASTLE_CKF_USER_PIN_FINAL_TRY);
	assert_true(ti.flags & FTCASTLE_CKF_USER_PIN_LOCKED);
	assert_true(ti.flags & FTCASTLE_CKF_USER_PIN_TO_BE_CHANGED);
	assert_false(ti.flags & FTCASTLE_CKF_USER_PIN_INITIALIZED);
}

static void
test_pin_tries_from_flags(void **state)
{
	unsigned char buf[64];
	struct ftcastle_tokeninfo ti;

	put_tokeninfo(buf, sizeof(buf), "t",
			FTCASTLE_CKF_USER_PIN_LOCKED | FTCASTLE_CKF_USER_PIN_FINAL_TRY);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_int_equal(ftcastle_pin_tries(&ti), 0);	/* locked wins over final try */

	put_tokeninfo(buf, sizeof(buf), "t", FTCASTLE_CKF_USER_PIN_FINAL_TRY);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_int_equal(ftcastle_pin_tries(&ti), 1);

	put_tokeninfo(buf, sizeof(buf), "t", FTCASTLE_CKF_USER_PIN_COUNT_LOW);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_int_equal(ftcastle_pin_tries(&ti), -1);	/* count low gives no number */

	put_tokeninfo(buf, sizeof(buf), "t", 0);
	assert_int_equal(ftcastle_parse_tokeninfo(buf, sizeof(buf), &ti), FTCASTLE_OK);
	assert_int_equal(ftcastle_pin_tries(&ti), -1);
	assert_int_equal(ftcastle_pin_tries(NULL), -1);
}

/* ---------- directory lookups ---------- */

static void
test_entry_is(void **state)
{
	unsigned char table[TABLE_LEN];
	struct ftcastle_dir dir;

	build_good_table(table);
	assert_int_equal(ftcastle_parse_dir(table, sizeof(table), &dir), FTCASTLE_OK);

	assert_true(ftcastle_entry_is(&dir.entries[6], "tkinfdir", "tokeninfo"));
	assert_false(ftcastle_entry_is(&dir.entries[6], "tkinfdir", "cardid"));
	assert_false(ftcastle_entry_is(&dir.entries[6], "pkcs11", "tokeninfo"));
	assert_false(ftcastle_entry_is(&dir.entries[3], "tkinfdir", "tokeninfo"));	/* folder */
	assert_false(ftcastle_entry_is(&dir.entries[7], "tkinfdir", "cardid"));
	assert_true(ftcastle_entry_is(&dir.entries[7], "", "cardid"));
	assert_false(ftcastle_entry_is(NULL, "tkinfdir", "tokeninfo"));
	assert_false(ftcastle_entry_is(&dir.entries[6], NULL, "tokeninfo"));
	assert_false(ftcastle_entry_is(&dir.entries[6], "tkinfdir", NULL));
}

/* ---------- PIN change ---------- */

static void
test_new_pin_len_ok(void **state)
{
	assert_false(ftcastle_new_pin_len_ok(0));
	assert_false(ftcastle_new_pin_len_ok(7));
	assert_true(ftcastle_new_pin_len_ok(8));
	assert_true(ftcastle_new_pin_len_ok(16));
	assert_false(ftcastle_new_pin_len_ok(17));
	assert_string_equal(FTCASTLE_MODEL, "ePass2003 Castle");
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_dir_good),
		cmocka_unit_test(test_dir_no_pkcs11_entries),
		cmocka_unit_test(test_dir_empty_or_short),
		cmocka_unit_test(test_dir_truncated_entry),
		cmocka_unit_test(test_dir_malformed_entries),
		cmocka_unit_test(test_dir_all_ff),
		cmocka_unit_test(test_dir_too_many_entries),
		cmocka_unit_test(test_obj_good_cert),
		cmocka_unit_test(test_obj_non_certificate_classes),
		cmocka_unit_test(test_obj_missing_class),
		cmocka_unit_test(test_obj_missing_or_empty_value),
		cmocka_unit_test(test_obj_length_runs_past_buffer),
		cmocka_unit_test(test_obj_length_u32_overflow),
		cmocka_unit_test(test_obj_truncated_header),
		cmocka_unit_test(test_obj_padding),
		cmocka_unit_test(test_obj_bad_fixed_sizes),
		cmocka_unit_test(test_obj_duplicates),
		cmocka_unit_test(test_obj_null_args),
		cmocka_unit_test(test_label_without_nul),
		cmocka_unit_test(test_label_with_nul_and_controls),
		cmocka_unit_test(test_label_truncation_keeps_utf8),
		cmocka_unit_test(test_label_absent_or_tiny_buffer),
		cmocka_unit_test(test_prkey_good),
		cmocka_unit_test(test_prkey_modulus_leading_zero),
		cmocka_unit_test(test_prkey_unusable),
		cmocka_unit_test(test_prkey_bad_sizes_and_duplicates),
		cmocka_unit_test(test_tokeninfo_good),
		cmocka_unit_test(test_tokeninfo_label_rules),
		cmocka_unit_test(test_tokeninfo_short_or_null),
		cmocka_unit_test(test_tokeninfo_pin_flags),
		cmocka_unit_test(test_pin_tries_from_flags),
		cmocka_unit_test(test_entry_is),
		cmocka_unit_test(test_new_pin_len_ok),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
