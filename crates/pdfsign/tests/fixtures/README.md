# Test fixtures

Made on the developer's machine from made-up text. No real documents.

## quartz.pdf

A one-page PDF written by macOS's own Quartz PDF context (classic xref table,
`/Info`, `/ID`, an embedded Courier subset), for `sign::tests::signs_quartz_pdf`.

Source text (`hopdong.txt`, two lines of made-up Vietnamese without diacritics):

```
Hop dong mau so 1
Noi dung thu nghiem
```

Command (macOS 27.2, build 26B123):

```sh
printf 'Hop dong mau so 1\nNoi dung thu nghiem\n' > hopdong.txt
cupsfilter hopdong.txt > quartz.pdf
```

Its `/Info` holds only `/Producer (macOS Version 27.2 \(Build 26B123\) Quartz PDFContext)`
and the creation and modification dates.
