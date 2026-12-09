/*
 * pkcs15-ftcastle.c: read-only PKCS#15 emulation of the Feitian "Castle"
 * file layout on ePass2003 tokens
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
 * Some CA-branded ePass2003 tokens (seen: MATBAO-CA, Vietnam) carry no
 * PKCS#15 application. Feitian's Castle middleware keeps the PKCS#11
 * objects in its own layout instead:
 *
 *   3F00/2003        DF, DF name "ENTERSAFE-ESPK"
 *   3F00/2003/6F01   directory table, 30-byte entries
 *   3F00/2003/xxxx   one EF per PKCS#11 object, entries in folder "pkcs11",
 *                    each a list of (u32 LE type, u32 LE length, value)
 *
 * This emulator publishes the X.509 certificates, the RSA private keys and
 * one user PIN. Binding sends only SELECT FILE, READ BINARY and the
 * driver's GET DATA (serial number); the card is authenticated to only when
 * a caller presents a PIN, through the ePass2003 driver's standard
 * EXTERNAL AUTHENTICATE PIN check.
 *
 * The PIN and private key settings follow OpenSC pull request #3835 by
 * Manoel Neto (https://github.com/OpenSC/OpenSC/pull/3835). Keys are
 * addressed by their raw vendor handle: once binding succeeds the driver is
 * switched to MSCP mode (SC_CARDCTL_ENTERSAFE_MSCP_MODE), in which it builds
 * the key file ID as 0xA000 | key_reference and refuses erase and key
 * writes. The token stays read-only: nothing here creates or changes
 * objects on the card.
 *
 * The PIN tries left cannot be read without the PIN, so they are reported
 * as unknown (-1).
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdlib.h>
#include <string.h>

#include "internal.h"
#include "cardctl.h"
#include "pkcs15.h"
#include "pkcs15-syn.h"
#include "ftcastle-parse.h"

#define FTCASTLE_DF_PATH	"3F002003"
#define FTCASTLE_DIR_FID	"\x6F\x01"
#define FTCASTLE_DF_NAME	"ENTERSAFE-ESPK"
#define FTCASTLE_MAX_EF_SIZE	16384	/* a Castle EF bigger than this is not trusted */
#define FTCASTLE_TOKEN_LABEL	"Feitian Castle"
#define FTCASTLE_PIN_AUTH_ID	"1"
#define FTCASTLE_PIN_REFERENCE	1	/* card-epass2003.c's EXTERNAL AUTHENTICATE PIN */
#define FTCASTLE_MANUFACTURER	"Feitian"

/*
 * Read up to `want` bytes (0 = whole EF) of transparent EF 3F00/2003/<fid>.
 * Never asks for more than the size the card reports for the EF.
 */
static int
ftcastle_read_ef(sc_card_t *card, const u8 fid[2], size_t want, u8 **out, size_t *out_len)
{
	sc_path_t path;
	sc_file_t *file = NULL;
	size_t size;
	u8 *buf;
	int r;

	*out = NULL;
	*out_len = 0;

	sc_format_path(FTCASTLE_DF_PATH, &path);
	r = sc_append_path_id(&path, fid, 2);
	LOG_TEST_RET(card->ctx, r, "bad path");

	r = sc_select_file(card, &path, &file);
	if (r < 0)
		return r;
	if (file->type != SC_FILE_TYPE_WORKING_EF || file->ef_structure != SC_FILE_EF_TRANSPARENT) {
		sc_file_free(file);
		return SC_ERROR_INVALID_DATA;
	}
	size = file->size;
	sc_file_free(file);

	if (size == 0 || size > FTCASTLE_MAX_EF_SIZE)
		return SC_ERROR_INVALID_DATA;
	if (want == 0 || want > size)
		want = size;

	buf = calloc(1, want);
	if (buf == NULL)
		return SC_ERROR_OUT_OF_MEMORY;
	r = sc_read_binary(card, 0, buf, want, NULL);
	if (r < 0) {
		free(buf);
		return r;
	}
	*out = buf;
	*out_len = (size_t)r;	/* may be shorter than asked; the parser copes */
	return SC_SUCCESS;
}

static int
ftcastle_detect(sc_pkcs15_card_t *p15card)
{
	sc_card_t *card = p15card->card;
	sc_path_t path;
	sc_file_t *df = NULL;
	int r;

	if (card->type != SC_CARD_TYPE_ENTERSAFE_FTCOS_EPASS2003
			|| card->driver == NULL || card->driver->short_name == NULL
			|| strcmp(card->driver->short_name, "epass2003") != 0)
		return SC_ERROR_WRONG_CARD;

	sc_format_path(FTCASTLE_DF_PATH, &path);
	r = sc_select_file(card, &path, &df);
	if (r < 0 || df == NULL) {
		sc_log(card->ctx, "Castle: DF 3F00/2003 not selectable");
		sc_file_free(df);
		return SC_ERROR_WRONG_CARD;
	}
	if (df->type != SC_FILE_TYPE_DF || df->namelen < strlen(FTCASTLE_DF_NAME)
			|| memcmp(df->name, FTCASTLE_DF_NAME, strlen(FTCASTLE_DF_NAME)) != 0) {
		sc_log(card->ctx, "Castle: DF 3F00/2003 is not " FTCASTLE_DF_NAME);
		sc_file_free(df);
		return SC_ERROR_WRONG_CARD;
	}
	sc_file_free(df);
	return SC_SUCCESS;
}

/* Set id from CKA_ID, or from the file ID when there is none.
 * Returns 0 when CKA_ID does not fit. */
static int
ftcastle_set_id(struct sc_pkcs15_id *id, const struct ftcastle_dir_entry *entry,
		const struct ftcastle_object *o)
{
	if (o->id.len > sizeof(id->value))
		return 0;
	if (o->id.len > 0) {
		memcpy(id->value, o->id.ptr, o->id.len);
		id->len = o->id.len;
	} else {
		id->value[0] = (entry->fid >> 8) & 0xFF;
		id->value[1] = entry->fid & 0xFF;
		id->len = 2;
	}
	return 1;
}

/* Add one certificate. Returns 1 if added, 0 if skipped, < 0 on fatal error. */
static int
ftcastle_add_cert(sc_pkcs15_card_t *p15card, const struct ftcastle_dir_entry *entry,
		const struct ftcastle_object *o)
{
	sc_context_t *ctx = p15card->card->ctx;
	struct sc_pkcs15_cert_info info;
	struct sc_pkcs15_object obj;
	struct sc_pkcs15_cert *cert = NULL;
	int r;

	memset(&info, 0, sizeof(info));
	memset(&obj, 0, sizeof(obj));

	if (!ftcastle_set_id(&info.id, entry, o)) {
		sc_log(ctx, "Castle: %04X: CKA_ID too long (%"SC_FORMAT_LEN_SIZE_T"u), skipped",
				entry->fid, o->id.len);
		return 0;
	}
	info.authority = o->has_cert_category
		&& o->cert_category == FTCASTLE_CK_CERTIFICATE_CATEGORY_AUTHORITY;

	if (ftcastle_copy_label(&o->label, obj.label, sizeof(obj.label)) == 0)
		snprintf(obj.label, sizeof(obj.label), "Certificate %04X", entry->fid);

	info.value.value = malloc(o->value.len);
	if (info.value.value == NULL)
		return SC_ERROR_OUT_OF_MEMORY;
	memcpy(info.value.value, o->value.ptr, o->value.len);
	info.value.len = o->value.len;

	/* Refuse anything OpenSC cannot parse as an X.509 certificate */
	r = sc_pkcs15_read_certificate(p15card, &info, 0, &cert);
	if (r < 0) {
		sc_log(ctx, "Castle: %04X: CKA_VALUE is not an X.509 certificate, skipped", entry->fid);
		free(info.value.value);
		return 0;
	}
	sc_pkcs15_free_certificate(cert);

	/* on success the object owns info.value */
	r = sc_pkcs15emu_add_x509_cert(p15card, &obj, &info);
	if (r < 0) {
		free(info.value.value);
		return r;
	}
	return 1;
}

/* Add one RSA private key. Returns 1 if added, 0 if skipped, < 0 on fatal error. */
static int
ftcastle_add_prkey(sc_pkcs15_card_t *p15card, const struct ftcastle_dir_entry *entry,
		const struct ftcastle_object *o)
{
	sc_context_t *ctx = p15card->card->ctx;
	struct sc_pkcs15_prkey_info info;
	struct sc_pkcs15_object obj;
	int r;

	memset(&info, 0, sizeof(info));
	memset(&obj, 0, sizeof(obj));

	if (!ftcastle_object_is_rsa_private_key(o)) {
		sc_log(ctx, "Castle: %04X: private key not usable (not RSA, no modulus, or "
				"key handle outside %04X..%04X), skipped", entry->fid,
				FTCASTLE_PRIV_HANDLE_MIN, FTCASTLE_PRIV_HANDLE_MAX);
		return 0;
	}
	if (!ftcastle_set_id(&info.id, entry, o)) {
		sc_log(ctx, "Castle: %04X: CKA_ID too long (%"SC_FORMAT_LEN_SIZE_T"u), skipped",
				entry->fid, o->id.len);
		return 0;
	}

	info.native = 1;
	/* the driver rebuilds the key file ID as 0xA000 | key_reference */
	info.key_reference = (int)(o->vendor_handle & 0xFF);
	info.modulus_length = ftcastle_modulus_bits(o);
	if (o->has_sign && o->sign)
		info.usage |= SC_PKCS15_PRKEY_USAGE_SIGN;
	if (o->has_sign_recover && o->sign_recover)
		info.usage |= SC_PKCS15_PRKEY_USAGE_SIGNRECOVER;
	if (o->has_decrypt && o->decrypt)
		info.usage |= SC_PKCS15_PRKEY_USAGE_DECRYPT;

	if (ftcastle_copy_label(&o->label, obj.label, sizeof(obj.label)) == 0)
		snprintf(obj.label, sizeof(obj.label), "Private key %04X", entry->fid);
	sc_pkcs15_format_id(FTCASTLE_PIN_AUTH_ID, &obj.auth_id);
	obj.flags = SC_PKCS15_CO_FLAG_PRIVATE;

	r = sc_pkcs15emu_add_rsa_prkey(p15card, &obj, &info);
	if (r < 0)
		return r;
	return 1;
}

static int
ftcastle_add_pin(sc_pkcs15_card_t *p15card, int tries_left)
{
	struct sc_pkcs15_auth_info info;
	struct sc_pkcs15_object obj;

	memset(&info, 0, sizeof(info));
	memset(&obj, 0, sizeof(obj));

	info.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
	sc_pkcs15_format_id(FTCASTLE_PIN_AUTH_ID, &info.auth_id);
	info.attrs.pin.reference = FTCASTLE_PIN_REFERENCE;
	info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_CASE_SENSITIVE
		| SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_NEEDS_PADDING;
	/* the card does not restrict the PIN to digits */
	info.attrs.pin.type = SC_PKCS15_PIN_TYPE_UTF8;
	/* same limits as internal_sanitize_pin_info() in card-epass2003.c */
	info.attrs.pin.min_length = 4;
	info.attrs.pin.max_length = 16;
	info.attrs.pin.stored_length = 16;
	info.attrs.pin.pad_char = 0x00;
	sc_format_path(FTCASTLE_DF_PATH, &info.path);
	info.tries_left = tries_left;

	strlcpy(obj.label, "PIN", sizeof(obj.label));
	obj.flags = SC_PKCS15_CO_FLAG_PRIVATE;

	return sc_pkcs15emu_add_pin_obj(p15card, &obj, &info);
}

/* Read and parse EF 3F00/2003/2440 (tkinfdir/tokeninfo) when the token has
 * one. Returns 1 when parsed, 0 when absent, unreadable or malformed. */
static int
ftcastle_read_tokeninfo(sc_card_t *card, const struct ftcastle_dir *dir,
		struct ftcastle_tokeninfo *ti)
{
	size_t i;

	for (i = 0; i < dir->count; i++) {
		const struct ftcastle_dir_entry *e = &dir->entries[i];
		u8 fid[2], *data = NULL;
		size_t data_len = 0;
		int r;

		if (!ftcastle_entry_is(e, FTCASTLE_TKINFDIR_FOLDER, "tokeninfo"))
			continue;
		fid[0] = (e->fid >> 8) & 0xFF;
		fid[1] = e->fid & 0xFF;
		r = ftcastle_read_ef(card, fid, 0, &data, &data_len);
		if (r < 0) {
			sc_log(card->ctx, "Castle: %04X tokeninfo not readable (%s), using defaults",
					e->fid, sc_strerror(r));
			return 0;
		}
		r = ftcastle_parse_tokeninfo(data, data_len, ti);
		free(data);
		if (r != FTCASTLE_OK) {
			sc_log(card->ctx, "Castle: %04X tokeninfo is malformed (%d), using defaults",
					e->fid, r);
			return 0;
		}
		return 1;
	}
	return 0;
}

static int
ftcastle_init(sc_pkcs15_card_t *p15card)
{
	sc_card_t *card = p15card->card;
	sc_context_t *ctx = card->ctx;
	struct ftcastle_dir *dir = NULL;
	struct ftcastle_tokeninfo ti;
	sc_serial_number_t serial;
	char serial_hex[2 * SC_MAX_SERIALNR + 1];
	u8 *table = NULL;
	size_t table_len = 0, i;
	int r, added = 0, prkeys = 0, mscp_on = 1, have_tokeninfo;

	LOG_FUNC_CALLED(ctx);

	/* The directory table must parse before the card is claimed */
	r = ftcastle_read_ef(card, (const u8 *)FTCASTLE_DIR_FID, 0, &table, &table_len);
	if (r < 0) {
		sc_log(ctx, "Castle: cannot read directory table 6F01: %s", sc_strerror(r));
		LOG_FUNC_RETURN(ctx, SC_ERROR_WRONG_CARD);
	}
	dir = calloc(1, sizeof(*dir));
	if (dir == NULL) {
		free(table);
		LOG_FUNC_RETURN(ctx, SC_ERROR_OUT_OF_MEMORY);
	}
	r = ftcastle_parse_dir(table, table_len, dir);
	free(table);
	if (r != FTCASTLE_OK) {
		sc_log(ctx, "Castle: 6F01 is not a directory table (%d)", r);
		free(dir);
		LOG_FUNC_RETURN(ctx, SC_ERROR_WRONG_CARD);
	}
	if (dir->skipped)
		sc_log(ctx, "Castle: skipped %"SC_FORMAT_LEN_SIZE_T"u malformed directory entries", dir->skipped);

	/* Optional: the token's own label and PIN state flags (tkinfdir/tokeninfo). */
	have_tokeninfo = ftcastle_read_tokeninfo(card, dir, &ti);
	if (have_tokeninfo && ti.has_flags)
		sc_log(ctx, "Castle: tokeninfo flags 0x%08X", (unsigned int)ti.flags);

	/* The serial comes from the chip (GET DATA), so it is the same on
	 * every read. Without it the token is not bound at all. */
	memset(&serial, 0, sizeof(serial));
	r = sc_card_ctl(card, SC_CARDCTL_GET_SERIALNR, &serial);
	if (r < 0 || serial.len == 0) {
		sc_log(ctx, "Castle: cannot read the chip serial number");
		free(dir);
		LOG_FUNC_RETURN(ctx, r < 0 ? r : SC_ERROR_INTERNAL);
	}
	r = sc_bin_to_hex(serial.value, serial.len, serial_hex, sizeof(serial_hex), 0);
	if (r != SC_SUCCESS) {
		free(dir);
		LOG_FUNC_RETURN(ctx, r);
	}

	/* From here on p15card is modified: clean up on error */
	set_string(&p15card->tokeninfo->label,
			have_tokeninfo && ti.label[0] != '\0' ? ti.label : FTCASTLE_TOKEN_LABEL);
	set_string(&p15card->tokeninfo->manufacturer_id, FTCASTLE_MANUFACTURER);
	set_string(&p15card->tokeninfo->serial_number, serial_hex);
	if (!p15card->tokeninfo->label || !p15card->tokeninfo->manufacturer_id
			|| !p15card->tokeninfo->serial_number) {
		r = SC_ERROR_OUT_OF_MEMORY;
		goto err;
	}
	/* Read-only: without it pkcs15-init could erase the card through the
	 * ePass2003 driver, which knows nothing about the Castle layout. */
	p15card->tokeninfo->flags = SC_PKCS15_TOKEN_READONLY;

	sc_file_free(p15card->file_app);
	p15card->file_app = sc_file_new();
	if (p15card->file_app == NULL) {
		r = SC_ERROR_OUT_OF_MEMORY;
		goto err;
	}
	sc_format_path(FTCASTLE_DF_PATH, &p15card->file_app->path);

	r = ftcastle_add_pin(p15card, ftcastle_pin_tries(have_tokeninfo ? &ti : NULL));
	if (r < 0)
		goto err;

	for (i = 0; i < dir->count; i++) {
		const struct ftcastle_dir_entry *e = &dir->entries[i];
		struct ftcastle_object o;
		u8 fid[2], *data = NULL;
		size_t data_len = 0;

		if (!ftcastle_entry_is_pkcs11_object(e))
			continue;
		if (e->used_size == 0)
			continue;
		fid[0] = (e->fid >> 8) & 0xFF;
		fid[1] = e->fid & 0xFF;

		/* read the used size, never more than the EF holds */
		r = ftcastle_read_ef(card, fid, e->used_size, &data, &data_len);
		if (r < 0) {
			sc_log(ctx, "Castle: %04X: not readable (%s), skipped", e->fid, sc_strerror(r));
			continue;
		}
		r = ftcastle_parse_object(data, data_len, &o);
		if (r != FTCASTLE_OK) {
			sc_log(ctx, "Castle: %04X: malformed object (%d), skipped", e->fid, r);
			free(data);
			continue;
		}
		if (ftcastle_object_is_x509_cert(&o)) {
			r = ftcastle_add_cert(p15card, e, &o);
			free(data);
			if (r < 0)
				goto err;
			added += r;
		} else if (o.has_class && o.cls == FTCASTLE_CKO_PRIVATE_KEY) {
			r = ftcastle_add_prkey(p15card, e, &o);
			free(data);
			if (r < 0)
				goto err;
			prkeys += r;
		} else {
			/* public keys are not needed: the certificates carry them */
			sc_log(ctx, "Castle: %04X: class %u not exposed", e->fid, (unsigned)o.cls);
			free(data);
		}
	}

	sc_log(ctx, "Castle: %d certificate(s), %d private key(s) exposed", added, prkeys);
	if (prkeys == 0)
		sc_log(ctx, "Castle: no usable private key; this token cannot sign");

	/* Only now that binding succeeded: address RSA keys by their raw
	 * vendor handle and refuse erase and key writes. */
	r = sc_card_ctl(card, SC_CARDCTL_ENTERSAFE_MSCP_MODE, &mscp_on);
	if (r < 0) {
		sc_log(ctx, "Castle: cannot switch the driver to MSCP mode: %s", sc_strerror(r));
		goto err;
	}

	free(dir);
	LOG_FUNC_RETURN(ctx, SC_SUCCESS);

err:
	free(dir);
	sc_pkcs15_card_clear(p15card);
	LOG_FUNC_RETURN(ctx, r);
}

int
sc_pkcs15emu_ftcastle_init_ex(sc_pkcs15_card_t *p15card, struct sc_aid *aid)
{
	(void)aid;

	if (p15card == NULL || p15card->card == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (ftcastle_detect(p15card) != SC_SUCCESS)
		return SC_ERROR_WRONG_CARD;
	return ftcastle_init(p15card);
}
