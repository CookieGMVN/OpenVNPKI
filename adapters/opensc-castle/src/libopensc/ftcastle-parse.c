/*
 * ftcastle-parse.c: parsers for the Feitian "Castle" file layout on
 * ePass2003 tokens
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
 * The input comes from a USB device and is parsed inside a process that
 * may hold PINs, so every length is checked against what is left in the
 * buffer before it is used, and nothing is ever read past `len`.
 */

#include <string.h>

#include "ftcastle-parse.h"

static unsigned int
get_u16_le(const unsigned char *p)
{
	return (unsigned int)p[0] | ((unsigned int)p[1] << 8);
}

static uint32_t
get_u32_le(const unsigned char *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int
all_bytes_are(const unsigned char *p, size_t len, unsigned char v)
{
	size_t i;

	for (i = 0; i < len; i++)
		if (p[i] != v)
			return 0;
	return 1;
}

/*
 * A zero-padded ASCII field: printable characters (no space), then only
 * zero bytes. Copies it NUL-terminated into out (size field_len + 1).
 * Returns 1 if well formed, 0 otherwise.
 */
static int
copy_ascii_field(const unsigned char *field, size_t field_len, char *out)
{
	size_t n = 0;

	while (n < field_len && field[n] != 0) {
		if (field[n] < 0x21 || field[n] > 0x7E)
			return 0;
		n++;
	}
	if (!all_bytes_are(field + n, field_len - n, 0))
		return 0;
	memcpy(out, field, n);
	out[n] = '\0';
	return 1;
}

static int
parse_dir_entry(const unsigned char *e, struct ftcastle_dir_entry *out)
{
	memset(out, 0, sizeof(*out));
	out->fid = get_u16_le(e);
	if (!copy_ascii_field(e + 2, FTCASTLE_DIR_FOLDER_LEN, out->folder))
		return 0;
	if (!copy_ascii_field(e + 12, FTCASTLE_DIR_NAME_LEN, out->name))
		return 0;
	out->type = e[25];
	out->alloc_size = get_u16_le(e + 26);
	out->used_size = get_u16_le(e + 28);

	if (out->fid == FTCASTLE_FOLDER_FID) {
		/* a folder entry names itself in the folder field */
		out->is_folder = 1;
		return out->folder[0] != '\0' && out->name[0] == '\0';
	}
	/* "used > allocated" is seen on real tokens (mscp/cmapfile), so the
	 * sizes are not cross-checked here; the reader caps reads at the EF
	 * size instead. */
	return out->fid != 0x0000 && out->name[0] != '\0';
}

int
ftcastle_parse_dir(const unsigned char *buf, size_t len, struct ftcastle_dir *dir)
{
	size_t off = 0;

	if (dir == NULL)
		return FTCASTLE_ERR_ARGS;
	memset(dir, 0, sizeof(*dir));
	if (buf == NULL)
		return FTCASTLE_ERR_ARGS;

	while (len - off >= FTCASTLE_DIR_ENTRY_LEN) {
		const unsigned char *e = buf + off;

		off += FTCASTLE_DIR_ENTRY_LEN;
		if (all_bytes_are(e, FTCASTLE_DIR_ENTRY_LEN, 0))
			continue;	/* unused slot */
		if (dir->count >= FTCASTLE_DIR_MAX_ENTRIES) {
			dir->skipped++;
			continue;
		}
		if (parse_dir_entry(e, &dir->entries[dir->count]))
			dir->count++;
		else
			dir->skipped++;
	}
	/* a partial entry at the end */
	if (off < len && !all_bytes_are(buf + off, len - off, 0))
		dir->skipped++;

	return dir->count > 0 ? FTCASTLE_OK : FTCASTLE_ERR_NO_ENTRIES;
}

int
ftcastle_entry_is_pkcs11_object(const struct ftcastle_dir_entry *entry)
{
	return entry != NULL && !entry->is_folder
		&& strcmp(entry->folder, FTCASTLE_PKCS11_FOLDER) == 0;
}

int
ftcastle_entry_is(const struct ftcastle_dir_entry *entry,
		const char *folder, const char *name)
{
	if (entry == NULL || entry->is_folder || folder == NULL || name == NULL)
		return 0;
	return strcmp(entry->folder, folder) == 0 && strcmp(entry->name, name) == 0;
}

static int
take_u32(const unsigned char *v, uint32_t vlen, int *has, uint32_t *out)
{
	if (*has || vlen != 4)
		return FTCASTLE_ERR_BAD_ATTR;
	*has = 1;
	*out = get_u32_le(v);
	return FTCASTLE_OK;
}

static int
take_bool(const unsigned char *v, uint32_t vlen, int *has, unsigned char *out)
{
	if (*has || vlen != 1)
		return FTCASTLE_ERR_BAD_ATTR;
	*has = 1;
	*out = v[0] ? 1 : 0;
	return FTCASTLE_OK;
}

static int
take_bytes(const unsigned char *v, uint32_t vlen, struct ftcastle_bytes *out)
{
	if (out->ptr != NULL)
		return FTCASTLE_ERR_BAD_ATTR;	/* duplicate */
	out->ptr = v;
	out->len = vlen;
	return FTCASTLE_OK;
}

int
ftcastle_parse_object(const unsigned char *buf, size_t len, struct ftcastle_object *obj)
{
	size_t off = 0;
	int r;

	if (obj == NULL)
		return FTCASTLE_ERR_ARGS;
	memset(obj, 0, sizeof(*obj));
	if (buf == NULL)
		return FTCASTLE_ERR_ARGS;

	for (;;) {
		size_t left = len - off;	/* off <= len holds throughout */
		const unsigned char *h = buf + off;
		const unsigned char *v;
		uint32_t type, vlen;

		if (left == 0)
			break;
		if (left < 8) {
			/* zero bytes after the last attribute are padding,
			 * anything else is half an attribute header */
			if (all_bytes_are(h, left, 0) || all_bytes_are(h, left, 0xFF))
				break;
			return FTCASTLE_ERR_TRUNCATED;
		}
		if (all_bytes_are(h, 8, 0) || all_bytes_are(h, 8, 0xFF))
			break;	/* padding */

		type = get_u32_le(h);
		vlen = get_u32_le(h + 4);
		/* compare against what is left, never compute off + vlen first */
		if ((size_t)vlen > left - 8)
			return FTCASTLE_ERR_OVERRUN;
		v = h + 8;
		off += 8 + (size_t)vlen;

		r = FTCASTLE_OK;
		switch (type) {
		case FTCASTLE_CKA_CLASS:
			r = take_u32(v, vlen, &obj->has_class, &obj->cls);
			break;
		case FTCASTLE_CKA_CERTIFICATE_TYPE:
			r = take_u32(v, vlen, &obj->has_cert_type, &obj->cert_type);
			break;
		case FTCASTLE_CKA_CERTIFICATE_CATEGORY:
			r = take_u32(v, vlen, &obj->has_cert_category, &obj->cert_category);
			break;
		case FTCASTLE_CKA_PRIVATE:
			if (obj->has_private || vlen != 1)
				return FTCASTLE_ERR_BAD_ATTR;
			obj->has_private = 1;
			obj->is_private = v[0] ? 1 : 0;
			break;
		case FTCASTLE_CKA_VALUE:
			r = take_bytes(v, vlen, &obj->value);
			break;
		case FTCASTLE_CKA_ID:
			r = take_bytes(v, vlen, &obj->id);
			break;
		case FTCASTLE_CKA_LABEL:
			r = take_bytes(v, vlen, &obj->label);
			break;
		case FTCASTLE_CKA_KEY_TYPE:
			r = take_u32(v, vlen, &obj->has_key_type, &obj->key_type);
			break;
		case FTCASTLE_CKA_VENDOR_KEY_HANDLE:
			r = take_u32(v, vlen, &obj->has_vendor_handle, &obj->vendor_handle);
			break;
		case FTCASTLE_CKA_SIGN:
			r = take_bool(v, vlen, &obj->has_sign, &obj->sign);
			break;
		case FTCASTLE_CKA_SIGN_RECOVER:
			r = take_bool(v, vlen, &obj->has_sign_recover, &obj->sign_recover);
			break;
		case FTCASTLE_CKA_DECRYPT:
			r = take_bool(v, vlen, &obj->has_decrypt, &obj->decrypt);
			break;
		case FTCASTLE_CKA_MODULUS:
			r = take_bytes(v, vlen, &obj->modulus);
			break;
		default:
			break;	/* not used; skipped */
		}
		if (r != FTCASTLE_OK)
			return r;
	}

	if (!obj->has_class)
		return FTCASTLE_ERR_NO_CLASS;
	if (obj->cls == FTCASTLE_CKO_CERTIFICATE && (obj->value.ptr == NULL || obj->value.len == 0))
		return FTCASTLE_ERR_NO_VALUE;
	return FTCASTLE_OK;
}

int
ftcastle_object_is_x509_cert(const struct ftcastle_object *obj)
{
	if (obj == NULL || !obj->has_class || obj->cls != FTCASTLE_CKO_CERTIFICATE)
		return 0;
	if (obj->has_cert_type && obj->cert_type != FTCASTLE_CKC_X_509)
		return 0;
	return obj->value.ptr != NULL && obj->value.len > 0;
}

size_t
ftcastle_modulus_bits(const struct ftcastle_object *obj)
{
	size_t i;

	if (obj == NULL || obj->modulus.ptr == NULL)
		return 0;
	for (i = 0; i < obj->modulus.len && obj->modulus.ptr[i] == 0; i++)
		;
	return (obj->modulus.len - i) * 8;
}

int
ftcastle_object_is_rsa_private_key(const struct ftcastle_object *obj)
{
	if (obj == NULL || !obj->has_class || obj->cls != FTCASTLE_CKO_PRIVATE_KEY)
		return 0;
	if (!obj->has_key_type || obj->key_type != FTCASTLE_CKK_RSA)
		return 0;
	if (!obj->has_vendor_handle || obj->vendor_handle < FTCASTLE_PRIV_HANDLE_MIN
			|| obj->vendor_handle > FTCASTLE_PRIV_HANDLE_MAX)
		return 0;
	return ftcastle_modulus_bits(obj) > 0;
}

size_t
ftcastle_copy_label(const struct ftcastle_bytes *label, char *out, size_t outlen)
{
	size_t n = 0, i;

	if (out == NULL || outlen == 0)
		return 0;
	out[0] = '\0';
	if (label == NULL || label->ptr == NULL)
		return 0;

	/* the label ends at the first NUL, or at the end of the attribute */
	while (n < label->len && label->ptr[n] != 0)
		n++;
	if (n > outlen - 1) {
		n = outlen - 1;
		/* step back over UTF-8 continuation bytes (10xxxxxx) so the
		 * cut lands on a character boundary, then drop the lead byte
		 * of the character that no longer fits */
		while (n > 0 && (label->ptr[n] & 0xC0) == 0x80)
			n--;
	}
	for (i = 0; i < n; i++) {
		unsigned char c = label->ptr[i];

		out[i] = (c < 0x20 || c == 0x7F) ? '?' : (char)c;
	}
	out[n] = '\0';
	return n;
}

/* Length of s[0..n) without a UTF-8 character cut short at its end: a
 * fixed-size field can end in the middle of one. */
static size_t
utf8_drop_cut_tail(const char *s, size_t n)
{
	size_t k = n, cont = 0, need;
	unsigned char lead;

	while (k > 0 && cont < 3 && ((unsigned char)s[k - 1] & 0xC0) == 0x80) {
		k--;
		cont++;
	}
	if (k == 0)
		return n;
	lead = (unsigned char)s[k - 1];
	if (lead >= 0xF0)
		need = 3;
	else if (lead >= 0xE0)
		need = 2;
	else if (lead >= 0xC0)
		need = 1;
	else
		return n;
	return cont < need ? k - 1 : n;
}

int
ftcastle_parse_tokeninfo(const unsigned char *buf, size_t len, struct ftcastle_tokeninfo *out)
{
	struct ftcastle_bytes label;
	size_t n;

	if (buf == NULL || out == NULL)
		return FTCASTLE_ERR_ARGS;
	memset(out, 0, sizeof(*out));
	if (len < FTCASTLE_TOKENINFO_MIN_LEN)
		return FTCASTLE_ERR_TRUNCATED;

	label.ptr = buf;
	label.len = FTCASTLE_TOKENINFO_LABEL_LEN;
	n = ftcastle_copy_label(&label, out->label, sizeof(out->label));
	n = utf8_drop_cut_tail(out->label, n);
	out->label[n] = '\0';
	/* the field is space padded, not zero padded */
	while (n > 0 && out->label[n - 1] == ' ')
		out->label[--n] = '\0';

	out->flags = get_u32_le(buf + FTCASTLE_TOKENINFO_FLAGS_OFF);
	out->has_flags = 1;
	return FTCASTLE_OK;
}

int
ftcastle_pin_tries(const struct ftcastle_tokeninfo *ti)
{
	if (ti == NULL || !ti->has_flags)
		return -1;
	if (ti->flags & FTCASTLE_CKF_USER_PIN_LOCKED)
		return 0;
	if (ti->flags & FTCASTLE_CKF_USER_PIN_FINAL_TRY)
		return 1;
	return -1;
}

int
ftcastle_new_pin_len_ok(size_t len)
{
	return len >= FTCASTLE_NEW_PIN_MIN && len <= FTCASTLE_NEW_PIN_MAX;
}
