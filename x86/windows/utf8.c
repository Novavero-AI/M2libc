/* SPDX-FileCopyrightText: (C) 2026 Novavero AI Inc.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Additional permission under GNU GPL version 3 section 7:
 * see LICENSE.EXCEPTION in the root of this project.
 *
 * A C string on this target is UTF-8, and ntdll takes and gives UTF-16:
 * every file name, the command line and the environment.  The two functions
 * here are the conversion each way, and everything that hands ntdll a string
 * or takes one back goes through them: _start and __open in libc-core.M1,
 * for both C libraries, and ntdll.c, unistd.c and process.c for the full
 * one.
 *
 * So this file is part of every program, beside bootstrap.c in the stages
 * that use it and beside ntdll.c in the rest, and it is written in the C all
 * three compilers that meet it take: cc_x86, which compiles M2-Planet, and
 * M2-Planet with and without --bootstrap-mode.  cc_x86 reads && and || as
 * the bitwise operators and a line that starts with # as a comment, so the
 * tests below are nested rather than joined.
 *
 * A string that is not what it is said to be has no conversion, and each
 * function answers -1 for one: the caller fails, and names no file, where
 * the nearest well-formed string would name a file nobody asked for.
 *
 * UTF-16 is read and written a byte at a time, low byte first, which is the
 * order Windows keeps it in and asks nothing of where the buffer starts.
 */

#ifndef __UTF8_C
#define __UTF8_C

/* The UTF-16 unit at w. */
int __utf16_get(char* w)
{
	return (255 & w[0]) + (256 * (255 & w[1]));
}

/* unit, as the UTF-16 unit at w. */
void __utf16_put(char* w, int unit)
{
	w[0] = unit;
	w[1] = unit / 256;
}

/* The UTF-8 string at s, as UTF-16 at w, ended by a zero unit.  Returns its
 * length in units, without that zero, or -1 if s is not UTF-8 or is more
 * than most units long.
 *
 * w has room for most units and the zero, and nothing is written past them,
 * whatever s holds.  No sequence decodes to more units than it has bytes, so
 * a string never reaches a most that is its own length in bytes.
 *
 * Not UTF-8, by RFC 3629: a byte that continues a sequence where none is
 * open, a sequence that ends before it has the bytes its first one promises,
 * a first byte from 0xF8 up, a code point spelled in more bytes than it
 * needs, one past U+10FFFF, and one from U+D800 to U+DFFF, which UTF-16
 * keeps for the two halves of a pair. */
int __utf8_to_utf16(char* s, char* w, int most)
{
	int c;
	int tail;
	int more;
	int least;
	int units;

	units = 0;
	c = 255 & s[0];
	while(0 != c)
	{
		s = s + 1;

		/* What the first byte says: how many more follow it, and the
		 * smallest code point that needs that many. */
		more = 0;
		least = 0;
		if(c >= 0xF8)
		{
			return -1;
		}
		else if(c >= 0xF0)
		{
			more = 3;
			least = 0x10000;
			c = c - 0xF0;
		}
		else if(c >= 0xE0)
		{
			more = 2;
			least = 0x800;
			c = c - 0xE0;
		}
		else if(c >= 0xC0)
		{
			more = 1;
			least = 0x80;
			c = c - 0xC0;
		}
		else if(c >= 0x80)
		{
			return -1;
		}

		/* The NUL that ends s is not a continuation byte, so a sequence
		 * the string ends inside stops here as well. */
		while(0 < more)
		{
			tail = 255 & s[0];
			if(tail < 0x80) return -1;
			if(tail > 0xBF) return -1;
			c = (64 * c) + (tail - 0x80);
			s = s + 1;
			more = more - 1;
		}

		if(c < least) return -1;
		if(c > 0x10FFFF) return -1;
		if(c >= 0xD800)
		{
			if(c <= 0xDFFF) return -1;
		}

		if(c >= 0x10000)
		{
			/* Past U+FFFF a code point is a pair: ten bits on U+D800
			 * and then ten on U+DC00. */
			if((units + 2) > most) return -1;
			c = c - 0x10000;
			__utf16_put(w + (2 * units), 0xD800 + (c / 1024));
			__utf16_put(w + (2 * units) + 2, 0xDC00 + (c % 1024));
			units = units + 2;
		}
		else
		{
			if((units + 1) > most) return -1;
			__utf16_put(w + (2 * units), c);
			units = units + 1;
		}

		c = 255 & s[0];
	}

	__utf16_put(w + (2 * units), 0);
	return units;
}

/* The UTF-16 string at w, which a zero unit ends, as UTF-8 at s, ended by a
 * NUL.  Returns its length in bytes, without the NUL, or -1 if w is not
 * UTF-16.
 *
 * A unit is at most three bytes of UTF-8 and a pair of them four, so s is
 * large enough with three bytes for each unit of w and one for the NUL.
 *
 * Not UTF-16: a unit from U+D800 to U+DBFF with no unit from U+DC00 to
 * U+DFFF after it, or one of those with none of the first before it.
 * Windows checks none of this, so a file name, a command line or an
 * environment may hold one, and UTF-8 has no spelling for it. */
int __utf16_to_utf8(char* w, char* s)
{
	int c;
	int low;
	int bytes;

	bytes = 0;
	c = __utf16_get(w);
	while(0 != c)
	{
		w = w + 2;

		if(c >= 0xD800)
		{
			if(c <= 0xDFFF)
			{
				if(c >= 0xDC00) return -1;
				low = __utf16_get(w);
				if(low < 0xDC00) return -1;
				if(low > 0xDFFF) return -1;
				w = w + 2;
				c = 0x10000 + (1024 * (c - 0xD800)) + (low - 0xDC00);
			}
		}

		if(c < 0x80)
		{
			s[bytes] = c;
			bytes = bytes + 1;
		}
		else if(c < 0x800)
		{
			s[bytes] = 0xC0 + (c / 64);
			s[bytes + 1] = 0x80 + (c % 64);
			bytes = bytes + 2;
		}
		else if(c < 0x10000)
		{
			s[bytes] = 0xE0 + (c / 4096);
			s[bytes + 1] = 0x80 + ((c / 64) % 64);
			s[bytes + 2] = 0x80 + (c % 64);
			bytes = bytes + 3;
		}
		else
		{
			s[bytes] = 0xF0 + (c / 262144);
			s[bytes + 1] = 0x80 + ((c / 4096) % 64);
			s[bytes + 2] = 0x80 + ((c / 64) % 64);
			s[bytes + 3] = 0x80 + (c % 64);
			bytes = bytes + 4;
		}

		c = __utf16_get(w);
	}

	s[bytes] = 0;
	return bytes;
}
#endif
