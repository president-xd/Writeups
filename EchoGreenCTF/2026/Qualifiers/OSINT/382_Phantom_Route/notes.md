# 382 Phantom Route — notes
No EXIF/metadata/trailing data (plain JFIF, ends at FFD9). No format spec found.
Evidence: green Chinese expressway signage (China), VMS reads "西沙屯桥至楼自庄桥 行驶畅通".
- 西沙屯桥 = G6 Jingzang (Badaling) Expwy x G4501 6th Ring interchange (Shahe, Changping, Beijing)
- 楼自庄桥 = G7 Jingxin Expwy x G4501 interchange (~3 km west of 西沙屯)
Mountainous cut with retaining wall + tunnel/tourist sign => Guangou/Juyongguan section of G6, inbound to Beijing;
VMS lists 西沙屯 first = next interchange for driver => G6 (on G7 inbound you'd hit 楼自庄 first).
Ranked candidates:
1. TAS{CN_G_6}
2. TAS{cn_g_6} / TAS{CN_G6} / TAS{CN-G-6}
3. TAS{CHN_G_6}
4. TAS{CN_G_7}  (G7 Jingxin, Deshengkou section — less likely)
5. TAS{CN_G_4501} (the 6th-ring segment the VMS describes — unlikely, photo is on mountain expwy)

## Round 2 (after CN_G_6, CN_G_7, CHN_G_6, cn_g_6 rejected)
OSM verification (Overpass):
- 西沙屯桥 (40.1711,116.2513) = G4501 六环路 x S321 顺沙路; G6/G110 (京藏高速, OSM ref "G6;G110") crosses 六环 ~1.2 km west at 西沙屯西桥 (116.237) — in traffic reports this G6 junction is commonly called 西沙屯桥.
- 楼自庄桥 (40.1665,116.2068) = G4501 六环路 x G7 京新高速.
- => The road named by the VMS segment 西沙屯桥→楼自庄桥 is G4501 Beijing 6th Ring Road (westbound/outer section), the only road joining both.
New ranked candidates (not yet tried):
1. TAS{CN_G_4501}   (route literally between the two named bridges)
2. TAS{CN_G6}       (format variant: hint says split, but maybe class+number joined after cc)
3. TAS{CN-G-6}
4. TAS{CN_G_110}    (G110 national highway concurrent on OSM with Badaling Expwy)
5. TAS{CHN_G_4501}
6. TAS{cn_g_4501}
OSM lanes check: G6 Guangou mountain section (居庸关/潭峪沟/石佛寺 tunnels) is 2 lanes per direction = matches photo (2 lanes + shoulder). G7 Deshengkou also 2 lanes. S3801 京礼高速 (Yanqing, mountainous, feeds G7) is a further outside candidate: TAS{CN_S_3801}.

## Round 3 (rejected so far: CN_G_6, CN_G_7, CHN_G_6, cn_g_6, CN_G_4501, CN_G6, CN-G-6, CN_G_110)
- Reverse search: Yandex (similar only), Google Lens "Exact matches: none" -> author's own photo; Commons (via api.wikimedia.org) has no 3000x4000 match.
- zh-wiki: G6 x 6th Ring = 百葛桥 (40.170,116.237), between 西沙屯桥 (6th Ring x S321, 116.251) and 楼自庄桥 (6th Ring x G7, 116.207).
  S3801 京礼高速 starts at 北六环 四家庄立交 (40.164,116.156), west of 楼自庄; 2 lanes/dir, mountain tunnels 白羊城沟/石峡/梯子峪/佛岩寺 (opened 2019).
- Sign beside the VMS = green-bordered pictorial of a Great Wall section + watchtower, tan plate ~6 glyphs (e.g. 八达岭古长城, at 石峡 next to S3801) -> Great-Wall-area mountain expressway.
Ranked round-3 candidates:
1. TAS{CN_S_3801}
2. TAS{CHN_G_7}
3. TAS{CN_S_38}
4. TAS{CHN_S_3801}
5. TAS{CN_G_06} / TAS{CN_G_07}

## ACCEPTED: TAS{CN_S_3801} (S3801 Jingli Expressway)
