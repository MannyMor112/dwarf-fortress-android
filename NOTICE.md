# Notice: Dwarf Fortress is not part of this repository

Dwarf Fortress Classic is free to download from [bay12games.com](https://www.bay12games.com/dwarves/), but it is not
free to redistribute. Its readme says: *"Copyright (c) 2002-2022. All rights are retained by Tarn Adams, save the
following: you may distribute modified text files from the data and raw folders."* The FMOD libraries it ships are
Firelight Technologies' property.

So this repository contains **only our own tools** (lifter scripts, runtime, Android app, build scripts, docs) and
a few modified text files from DF's `data/init` folder (`oracle/*.txt`), which the licence above allows.

It does **not** contain, and must never receive:
- the Dwarf Fortress tarball, binaries, libraries or data;
- anything generated from the binary (Stage A analysis, lifted IR, objects, generated link tables, the ARM64 binary);
- APKs built with this repository (they contain the translated game and its data).

Everyone builds their own copy from their own download of the game. Do not upload built APKs anywhere public.
This project is not affiliated with or endorsed by Bay 12 Games.
