# 381 Ghost Station - notes
No format spec in the PNG (only IHDR/IDAT/IEND chunks, no metadata, no trailing data).

## Identification (confirmed)
- Station: SHELL GLEN WAVERLEY (Shell dealer site, not Reddy Express), Glen Waverley VIC 3150, Australia
- Corner High Street Road (State Route 24) & Gallaghers Road. -37.8756, 145.1789
- Addresses in public sources:
  - Google Maps listing + OSM/Nominatim + U-Haul agent list: **203 Gallaghers Rd, Glen Waverley VIC 3150**
  - Shell station locator (find.shell.com 10111537) / ServoTrack: **886 High St Rd, Glen Waverley VIC 3150**
- Saving on foreground sign: "All supermarket Fuel Docket save 4c per Litre, T&Cs apply, Max 100 Litres"
- Price board: Unleaded E10 182.9, Unleaded 183.9, Diesel 183.9
- Street View Feb 2025 at 886 High St Rd matches: double-storey house w/ pillars (NW corner), red-brick building + picnic tables + chain fence (NE corner).

## Ranked candidates
1. TAS{203_GALLAGHERS_RD_GLEN_WAVERLEY_4C}
2. TAS{203_GALLAGHERS_ROAD_GLEN_WAVERLEY_4C}
3. TAS{886_HIGH_ST_RD_GLEN_WAVERLEY_4C}
4. TAS{886_HIGH_STREET_ROAD_GLEN_WAVERLEY_4C}
5. TAS{203_GALLAGHERS_RD_GLEN_WAVERLEY_VIC_3150_4C}
6. TAS{886_HIGH_ST_RD_GLEN_WAVERLEY_VIC_3150_4C}
7. TAS{203_GALLAGHERS_RD_GLEN_WAVERLEY_4CPL} / ..._4C_PER_LITRE / ..._0.04
8. TAS{203_GALLAGHERS_RD_GLEN_WAVERLEY_3150_4C}

## Re-verification (round 2)
Street View Feb 2025, panorama on Gallaghers Rd at High St Rd corner looking N (sv2.png): same grassy fenced lot with metal picnic-table frames,
red-brick flat-roof building, double-storey house with pillars behind; street sign "GALLAGHERS RD" on the signal pole (blurred in challenge photo).
Station identification confirmed: Shell Glen Waverley (Shell id 10111537), SW corner High St Rd / Gallaghers Rd.

Rejected: 203_GALLAGHERS_RD/ROAD_GLEN_WAVERLEY_4C, 886_HIGH_ST_RD / HIGH_STREET_ROAD / HIGH_STREET_RD _GLEN_WAVERLEY_4C, +_VIC_3150_4C, AU_203_GALLAGHERS_RD_4C, trailing _4 variants.

## New ranked candidates (AU prefix)
1. TAS{AU_886_HIGH_ST_RD_4C}
2. TAS{AU_886_HIGH_ST_RD_GLEN_WAVERLEY_4C}
3. TAS{AU_203_GALLAGHERS_RD_GLEN_WAVERLEY_4C}
4. TAS{AU_VIC_GLEN_WAVERLEY_4C}
5. TAS{AU_886_HIGH_STREET_RD_GLEN_WAVERLEY_4C}
6. TAS{AU_886_HIGH_ST_RD_GLEN_WAVERLEY_VIC_3150_4C}
7. TAS{AU_GLEN_WAVERLEY_4C}
8. TAS{AU_886_HIGH_ST_RD_GLEN_WAVERLEY_0.04}

## Round 3 (Push381GhostStation)
- Re-verified: Street View Feb 2025 (sv1/sv2) house w/ pillars + red-brick bldg + picnic frames match exactly; station = Shell / "The Corner Servo", SW cnr High St Rd & Gallaghers Rd.
- Address sources: Google Maps (Shell + The Corner Servo) / MapQuest / PetrolSpy / Ray White lease: 203 Gallaghers Rd(oad), Glen Waverley VIC 3150; Shell locator + ServoTrack + fuelprice.io (old "Fuel On High" Westside): 886 High St Rd. OSM node 105484652 has no address (Nominatim: Shell, High Street Road, Glen Waverley, 3150).
- zsteg -a / LSB: nothing; no metadata. Google Lens: no exact matches; Yandex: no source.
- Game info / refetch: no format text anywhere.
- All submissions + results in submit_results.txt.
- flag.txt previously contained TAS{AU_886_HIGH_ST_RD_4C} written by an earlier agent; it was REJECTED, so flag.txt was removed.
- After 50 submissions (see submit_results.txt) none was accepted. The facts are solid; the flag format is unknown (no format text anywhere).

## ACCEPTED (13:0x UTC): TAS{203_GALLAGHERS_ROAD_GLEN_WAVERLEY_VIC_AU_4}
Format (from organiser hint via user): TAS{NUMBER_STREET_NAME_SUBURB_STATE_COUNTRY_CODE_NUMBER}; Google Maps address 203 Gallaghers Rd (ROAD spelled out), saving number 4.
