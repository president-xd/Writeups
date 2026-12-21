# PROJECT ECHO TRACE

> **THE RECORDING WAS EDITED. THE EVIDENCE WASN'T.**

Difficulty: Intermediate - Advanced | Flag format: `TAS{...}` | Instance: MAIN

## Scenario

A journalist received an anonymous audio recording that appears to capture a company executive discussing an
illegal financial transaction. The recording was published. The executive says it was manipulated.

Investigators recovered a USB drive holding the published recording, an earlier audio version, photographs, transcripts and
unrelated-looking files. The company's security office also supplied access, asset and session records for the day in question.

**This is a fully synthetic exercise.** All people, companies, devices and recordings are invented. The "speech" is
synthetic and not intelligible by design; use the transcripts for the claimed content. Times are UTC unless a field says otherwise.

## Your task

Establish which recording is authentic, what was changed, and who distributed the altered version.

| # | Stage | Question |
|---|---|---|
| 1 | Original recording | Which audio file is the untouched recorder output? Identify the recording device and its reference. |
| 2 | Hidden message | The authentic recording carries something that is not audible speech. Recover it. |
| 3 | Photo timeline | Relate a photograph to the authentic recording's timeline. At what second of the recording was it taken, and by which device? |
| 4 | Appended data | One image carries data that a normal viewer does not show. Recover it. |
| 5 | Attribution | Combine the evidence: who distributed the altered recording, on which machine, and when was it exported? |

## Flag formats (all letters upper case, no spaces)

1. `TAS{ORIG_<recorder_serial>_<recorder_reference>}` - 8 hex characters each, taken from the authentic recording's recorder metadata.
2. `TAS{SPEC_<KEYWORD>_<REF>}` - both values come from the hidden message.
3. `TAS{SHUTTER_T<seconds>_<last4>}` - whole seconds into the authentic recording at which the photo was taken, and the last four characters of that phone's body serial number.
4. `TAS{PAYLOAD_<token>}` - the session token stored in the recovered data.
5. `TAS{ATTRIB_<employee_id>_<workstation_asset_tag>_<HHMM>}` - the distributor's employee ID, the workstation asset tag, and the UTC export time (hour and minute) of the altered file.

## Evidence (`EVIDENCE/`)

- `AUDIO/` - two WAV recordings
- `PHOTOS/` - three JPEG photographs
- `IMAGES/` - one PNG image
- `TRANSCRIPT/` - transcript of the published version (text and SRT)
- `RECORDS/` - security-office records and a USB description
- `MISC/` - other files found on the drive
- `SHA256SUMS.txt` - integrity list for every evidence file (`sha256sum -c SHA256SUMS.txt`)

## Rules

- Everything you need is in this package. Not every file is relevant, and not every clue means what it first appears to.
- Work in a copy; never modify the originals.
- Use any tools you like (Audacity, sox, ffmpeg, exiftool, Python, CyberChef, hex editors).
- A claim is only worth submitting if the evidence supports it.
