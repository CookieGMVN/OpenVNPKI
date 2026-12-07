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
 * This emulator exposes the X.509 certificates only. It defines no PIN
 * object and no private key object, and it sends only SELECT FILE, READ
 * BINARY and the driver's GET DATA (serial number). It never authenticates
 * to the card: how the Castle middleware presents the PIN is not known,
 * and every wrong guess would use up one of the token's few PIN tries.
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
#define FTCASTLE_TOKEN_LABEL	"Feitian Castle (read-only)"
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

	if (o->id.len > sizeof(info.id.value)) {
		sc_log(ctx, "Castle: %04X: CKA_ID too long (%"SC_FORMAT_LEN_SIZE_T"u), skipped",
				entry->fid, o->id.len);
		return 0;
	}
	if (o->id.len > 0) {
		memcpy(info.id.value, o->id.ptr, o->id.len);
		info.id.len = o->id.len;
	} else {
		/* no CKA_ID: fall back to the file ID, which is stable */
		info.id.value[0] = (entry->fid >> 8) & 0xFF;
		info.id.value[1] = entry->fid & 0xFF;
		info.id.len = 2;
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

static int
ftcastle_init(sc_pkcs15_card_t *p15card)
{
	sc_card_t *card = p15card->card;
	sc_context_t *ctx = card->ctx;
	struct ftcastle_dir *dir = NULL;
	sc_serial_number_t serial;
	char serial_hex[2 * SC_MAX_SERIALNR + 1];
	u8 *table = NULL;
	size_t table_len = 0, i;
	int r, added = 0;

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
	set_string(&p15card->tokeninfo->label, FTCASTLE_TOKEN_LABEL);
	set_string(&p15card->tokeninfo->manufacturer_id, FTCASTLE_MANUFACTURER);
	set_string(&p15card->tokeninfo->serial_number, serial_hex);
	if (!p15card->tokeninfo->label || !p15card->tokeninfo->manufacturer_id
			|| !p15card->tokeninfo->serial_number) {
		r = SC_ERROR_OUT_OF_MEMORY;
		goto err;
	}
	p15card->tokeninfo->flags = SC_PKCS15_TOKEN_READONLY;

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
		if (!ftcastle_object_is_x509_cert(&o)) {
			/* public and private key descriptions are not exposed */
			sc_log(ctx, "Castle: %04X: class %u not exposed", e->fid, (unsigned)o.cls);
			free(data);
			continue;
		}
		r = ftcastle_add_cert(p15card, e, &o);
		free(data);
		if (r < 0)
			goto err;
		added += r;
	}

	sc_log(ctx, "Castle: %d certificate(s) exposed, read-only", added);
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
