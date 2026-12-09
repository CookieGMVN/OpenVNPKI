/*
 * ftcastle-parse.h: parsers for the Feitian "Castle" file layout on
 * ePass2003 tokens (directory table EF 2003/6F01 and the object files in folder "pkcs11")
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
 * These functions are pure: they take a byte buffer read from the token
 * and never touch a card, so they can be unit tested on their own. Every
 * byte is treated as untrusted input.
 */

#ifndef OPENSC_FTCASTLE_PARSE_H
#define OPENSC_FTCASTLE_PARSE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Directory table (EF 2003/6F01): 30-byte entries */
#define FTCASTLE_DIR_ENTRY_LEN		30
#define FTCASTLE_DIR_FOLDER_LEN		10
#define FTCASTLE_DIR_NAME_LEN		12
#define FTCASTLE_DIR_MAX_ENTRIES	64
#define FTCASTLE_FOLDER_FID		0xFFFFu
#define FTCASTLE_PKCS11_FOLDER		"pkcs11"
#define FTCASTLE_TKINFDIR_FOLDER	"tkinfdir"

/* Token info (EF 2003/2440, folder tkinfdir): the vendor middleware reads
 * the first 32 bytes as the CK_TOKEN_INFO label and a u32 little-endian
 * flag word at offset 32 (PKCS#11 CKF_* token flags). */
#define FTCASTLE_TOKENINFO_LABEL_LEN	32
#define FTCASTLE_TOKENINFO_FLAGS_OFF	32
#define FTCASTLE_TOKENINFO_MIN_LEN	(FTCASTLE_TOKENINFO_FLAGS_OFF + 4)

/* CKF_* bits of the token info flag word that concern the user PIN.
 * The vendor driver ORs them into CK_TOKEN_INFO.flags. */
#define FTCASTLE_CKF_USER_PIN_INITIALIZED	0x00000008u
#define FTCASTLE_CKF_USER_PIN_COUNT_LOW		0x00010000u
#define FTCASTLE_CKF_USER_PIN_FINAL_TRY		0x00020000u
#define FTCASTLE_CKF_USER_PIN_LOCKED		0x00040000u
#define FTCASTLE_CKF_USER_PIN_TO_BE_CHANGED	0x00080000u

/* Return codes. Everything except FTCASTLE_OK means "do not use". */
#define FTCASTLE_OK			0
#define FTCASTLE_ERR_ARGS		-1 /* NULL pointer or similar */
#define FTCASTLE_ERR_TRUNCATED		-2 /* header cut short */
#define FTCASTLE_ERR_OVERRUN		-3 /* a length runs past the buffer */
#define FTCASTLE_ERR_NO_CLASS		-4 /* CKA_CLASS missing */
#define FTCASTLE_ERR_NO_VALUE		-5 /* certificate without CKA_VALUE */
#define FTCASTLE_ERR_BAD_ATTR		-6 /* wrong size or duplicate attribute */
#define FTCASTLE_ERR_NO_ENTRIES		-7 /* directory table has no usable entry */

/* The PKCS#11 attribute and class values used here */
#define FTCASTLE_CKA_CLASS			0x000u
#define FTCASTLE_CKA_PRIVATE			0x002u
#define FTCASTLE_CKA_LABEL			0x003u
#define FTCASTLE_CKA_VALUE			0x011u
#define FTCASTLE_CKA_CERTIFICATE_TYPE		0x080u
#define FTCASTLE_CKA_CERTIFICATE_CATEGORY	0x087u
#define FTCASTLE_CKA_ID				0x102u
#define FTCASTLE_CKA_KEY_TYPE			0x100u
#define FTCASTLE_CKA_DECRYPT			0x105u
#define FTCASTLE_CKA_SIGN			0x108u
#define FTCASTLE_CKA_SIGN_RECOVER		0x109u
#define FTCASTLE_CKA_MODULUS			0x120u
/* Vendor attribute: the card's internal key handle (0xA0xx for private
 * keys, 0x80xx for public keys), u32 little-endian. */
#define FTCASTLE_CKA_VENDOR_KEY_HANDLE		0x80000100u

#define FTCASTLE_CKO_CERTIFICATE		1u
#define FTCASTLE_CKO_PUBLIC_KEY			2u
#define FTCASTLE_CKO_PRIVATE_KEY		3u
#define FTCASTLE_CKC_X_509			0u
#define FTCASTLE_CK_CERTIFICATE_CATEGORY_AUTHORITY 2u
#define FTCASTLE_CKK_RSA			0u

/* Private key handles the ePass2003 driver can address in MSCP mode: it
 * rebuilds the file ID as 0xA000 | key_ref (one byte), so only handles
 * 0xA020..0xA0FF survive the round trip. Anything else would address a
 * different key or none, so such keys are not published. */
#define FTCASTLE_PRIV_HANDLE_MIN		0xA020u
#define FTCASTLE_PRIV_HANDLE_MAX		0xA0FFu

struct ftcastle_dir_entry {
	unsigned int fid;			/* host order; 0xFFFF for a folder */
	char folder[FTCASTLE_DIR_FOLDER_LEN + 1]; /* always NUL-terminated */
	char name[FTCASTLE_DIR_NAME_LEN + 1];	/* always NUL-terminated */
	unsigned char type;			/* byte 25: D0, DB, 93, ... */
	unsigned int alloc_size;		/* bytes 26..27, little-endian */
	unsigned int used_size;			/* bytes 28..29, little-endian */
	int is_folder;
};

struct ftcastle_dir {
	struct ftcastle_dir_entry entries[FTCASTLE_DIR_MAX_ENTRIES];
	size_t count;	/* well-formed, non-empty entries kept */
	size_t skipped;	/* dropped: malformed, past the cap, or a partial tail */
};

/*
 * Parse a directory table. All-zero slots are unused and ignored.
 * Malformed entries are skipped and counted in dir->skipped.
 * Returns FTCASTLE_OK when at least one well-formed entry was found,
 * FTCASTLE_ERR_NO_ENTRIES otherwise.
 */
int ftcastle_parse_dir(const unsigned char *buf, size_t len, struct ftcastle_dir *dir);

/* True for a file (not folder) entry inside the "pkcs11" folder. */
int ftcastle_entry_is_pkcs11_object(const struct ftcastle_dir_entry *entry);

/* True for the file entry `folder`/`name` (for example tkinfdir/tokeninfo). */
int ftcastle_entry_is(const struct ftcastle_dir_entry *entry,
		const char *folder, const char *name);

/*
 * Token info (EF 2003/2440). The label is the 32-byte field at offset 0,
 * NUL-terminated in out->label and with trailing spaces removed; control
 * characters become '?'. The flags are the u32 at offset 32.
 *
 * Errors: a buffer shorter than FTCASTLE_TOKENINFO_MIN_LEN is truncated.
 */
struct ftcastle_tokeninfo {
	char label[FTCASTLE_TOKENINFO_LABEL_LEN + 1];
	int has_flags;
	uint32_t flags;
};

int ftcastle_parse_tokeninfo(const unsigned char *buf, size_t len, struct ftcastle_tokeninfo *out);

/* PIN tries left that the token info states: -1 when unknown, 0 when the
 * PIN is locked and 1 when it is the final try. */
int ftcastle_pin_tries(const struct ftcastle_tokeninfo *ti);

/*
 * User PIN change on a Castle token (card-epass2003.c, MSCP mode).
 *
 * The model card-epass2003.c reports for a Castle token, so a PKCS#11
 * caller can tell it apart from other ePass2003 cards.
 *
 * New PIN length: the CA's own software takes PINs of 8 to 255 characters
 * (its PIN dialog and token init check that), and card-epass2003.c handles
 * at most 16 (internal_sanitize_pin_info()). A new PIN outside 8..16 is
 * refused before anything reaches the card.
 */
#define FTCASTLE_MODEL			"ePass2003 Castle"
#define FTCASTLE_NEW_PIN_MIN		8
#define FTCASTLE_NEW_PIN_MAX		16

/* True when a new user PIN of `len` bytes may be written. */
int ftcastle_new_pin_len_ok(size_t len);

/* A view into the caller's buffer; ptr is NULL when absent. */
struct ftcastle_bytes {
	const unsigned char *ptr;
	size_t len;
};

struct ftcastle_object {
	int has_class;
	uint32_t cls;			/* CKA_CLASS */
	int has_cert_type;
	uint32_t cert_type;		/* CKA_CERTIFICATE_TYPE */
	int has_cert_category;
	uint32_t cert_category;		/* CKA_CERTIFICATE_CATEGORY */
	int has_private;
	unsigned char is_private;	/* CKA_PRIVATE */
	struct ftcastle_bytes value;	/* CKA_VALUE */
	struct ftcastle_bytes id;	/* CKA_ID */
	struct ftcastle_bytes label;	/* CKA_LABEL, UTF-8, maybe no NUL */
	int has_key_type;
	uint32_t key_type;		/* CKA_KEY_TYPE */
	int has_vendor_handle;
	uint32_t vendor_handle;		/* FTCASTLE_CKA_VENDOR_KEY_HANDLE */
	int has_sign;
	unsigned char sign;		/* CKA_SIGN */
	int has_sign_recover;
	unsigned char sign_recover;	/* CKA_SIGN_RECOVER */
	int has_decrypt;
	unsigned char decrypt;		/* CKA_DECRYPT */
	struct ftcastle_bytes modulus;	/* CKA_MODULUS, big-endian */
};

/*
 * Parse an object file: repeated (u32 LE type, u32 LE length, value).
 * Parsing stops at the end of the buffer, when fewer than 8 bytes remain,
 * or at an all-0x00 / all-0xFF header (padding). The returned views
 * point into buf, so buf must outlive obj.
 *
 * Errors: a length that runs past the buffer, a missing CKA_CLASS, a
 * fixed-size attribute of the wrong size, a duplicate of an attribute we
 * use, and a certificate without a non-empty CKA_VALUE.
 */
int ftcastle_parse_object(const unsigned char *buf, size_t len, struct ftcastle_object *obj);

/* True for an X.509 certificate object with a non-empty value. */
int ftcastle_object_is_x509_cert(const struct ftcastle_object *obj);

/*
 * True for an RSA private key that can be published: CKA_KEY_TYPE is RSA,
 * the modulus has a non-zero byte, and the vendor key handle is in
 * FTCASTLE_PRIV_HANDLE_MIN..FTCASTLE_PRIV_HANDLE_MAX.
 */
int ftcastle_object_is_rsa_private_key(const struct ftcastle_object *obj);

/* Key size in bits from CKA_MODULUS, not counting leading zero bytes;
 * 0 when there is no modulus. */
size_t ftcastle_modulus_bits(const struct ftcastle_object *obj);

/*
 * Copy a CKA_LABEL into out (size outlen, > 0) as a NUL-terminated
 * string. Stops at the first NUL in the label, replaces ASCII control
 * characters with '?', and when it must truncate it never splits a UTF-8
 * sequence. Returns the number of bytes written, not counting the NUL.
 */
size_t ftcastle_copy_label(const struct ftcastle_bytes *label, char *out, size_t outlen);

#ifdef __cplusplus
}
#endif

#endif /* OPENSC_FTCASTLE_PARSE_H */
