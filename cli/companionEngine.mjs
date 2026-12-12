// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// SSANJ Desktop Companion Engine — Top 15 Zero-Conflict Original Pixel Mascots
// Tailored per-species animations + persistent selection (~/.ssanj/companion.json) + cross-OS Buddy sync.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const SPRITE_PALETTE = {
  ".": null,
  O: "#A3C952", // Matte Olive
  B: "#C6EB73", // Bright Olive Highlight
  D: "#4D681D", // Dark Olive Shade
  K: "#0D0F0E", // Obsidian Outline / Pupil
  G: "#1F2937", // Charcoal
  S: "#475569", // Slate Steel
  W: "#F8FAFC", // Crisp White / Fangs
  R: "#F43F5E", // Crimson Gums / Gills / Accent
  P: "#FDA4AF", // Soft Coral Blush
  C: "#38BDF8", // Neon Cyan
  E: "#0284C7", // Deep Ocean Blue
  Y: "#FACC15", // Luminous Gold
  A: "#F59E0B", // Amber Horn / Stinger
  V: "#A78BFA", // Violet Glow
  M: "#34D399", // Emerald Mint
  N: "#92684A", // Warm Earth Brown
  T: "#C49A6C", // Light Tan
  Q: "#E5E7EB", // Cream Highlight
};

export const SAFE_COMPANIONS = [
  {
    id: "apex-croc",
    num: 1,
    name: "Apex Crocodile",
    habitat: "WATER",
    tagline: "Your OG armored 5-plane guard with interlocking jaws.",
    animStyle: "jaw_snap",
    animLabel: "Jaw Snap & Blink",
    frames: {
      idle: [
        "....DD..DD........",
        "...OOOOOOOOO......",
        "..OBBBBBBOOYKOO...",
        ".OOOOOOOOWWWWWWO..",
        ".ODDDDDDORRRRRRO..",
        ".OOOOOOOOWWWWWWO..",
        "..ODDDDDDDDDDDDO..",
        "...DD.DD...DD.DD..",
      ],
      animA: [
        "....DD..DD........",
        "...OOOOOOOOO......",
        "..OBBBBBBOOYKOO...",
        ".OOOOOOOOWWWWWWO..",
        ".ODDDDDDORRRRRRO..",
        ".OOOOOOOOWWWWWWO..",
        "..ODDDDDDDDDDDDO..",
        "..DD..DD..DD..DD..",
      ],
      blink: [
        "....DD..DD........",
        "...OOOOOOOOO......",
        "..OBBBBBBDDDDDO...",
        ".OOOOOOOOWWWWWWO..",
        ".ODDDDDDORRRRRRO..",
        ".OOOOOOOOWWWWWWO..",
        "..ODDDDDDDDDDDDO..",
        "...DD.DD...DD.DD..",
      ],
      action: [
        "....DD..DD........",
        "...OOOOOOOOO..OO..",
        "..OBBBBBBOOYKOO...",
        ".OOOOOOOOWWWWWWO..",
        ".ODDDDDDRRRRRRRO..",
        ".ODDDDDDRRRRRRRO..",
        ".OOOOOOOOWWWWWWO..",
        "..DD..DD...DD.DD..",
      ],
    },
  },
  {
    id: "hammerhead",
    num: 2,
    name: "Hammerhead Shark",
    habitat: "WATER",
    tagline: "360° telemetry sweeper scanning diffs at full speed.",
    animStyle: "fin_swim",
    animLabel: "Fin Weave & Glide",
    frames: {
      idle: [
        "......SS..........",
        ".CC..SSSS..CC.....",
        "YCKSSSSSSSKCY.....",
        ".CCSSSSSSSSCC.....",
        "...SSWWWWWSS......",
        "..SSRRRRRRRSS.....",
        ".SS..SSSS..SS.....",
        ".....S..S.........",
      ],
      animA: [
        ".......SS.........",
        ".CC...SSSS..CC....",
        "YCKSSSSSSSKCY.....",
        ".CC.SSSSSSSS.CC...",
        "....SSWWWWWSS.....",
        "...SSRRRRRRRSS....",
        "....SS.SSSS.SS....",
        "......S...S.......",
      ],
      blink: [
        "......SS..........",
        ".CC..SSSS..CC.....",
        "GCKSSSSSSSKCG.....",
        ".CCSSSSSSSSCC.....",
        "...SSWWWWWSS......",
        "..SSRRRRRRRSS.....",
        ".SS..SSSS..SS.....",
        ".....S..S.........",
      ],
      action: [
        "......CC..........",
        ".CC..CCCC..CC.....",
        "YCKCCCCCCCCKY.....",
        ".CCSSSSSSSSCC.....",
        "..SSWWWWWWWSS.....",
        "..SSRRRRRRRSS.....",
        ".SS..SSSS..SS.....",
        "....S....S........",
      ],
    },
  },
  {
    id: "mosasaurus",
    num: 3,
    name: "Mosasaurus",
    habitat: "WATER",
    tagline: "Deep-stack prehistoric hunter built for massive monorepos.",
    animStyle: "deep_chomper",
    animLabel: "Submerged Surge & Bite",
    frames: {
      idle: [
        "....EEEEEE........",
        "..EECCCCCCEE......",
        ".EECYKEEEEEEWWO...",
        ".EEEEEECCCCCCWWO..",
        "..EEEEERRRRRRRO...",
        "...EEEWWWWWWWWO...",
        "..CC..EEEE..CC....",
        "......E..E........",
      ],
      animA: [
        ".....EEEEEE.......",
        "...EECCCCCCEE.....",
        "..EECYKEEEEEEWWO..",
        ".EEEEEEECCCCCCWO..",
        "...EEEEERRRRRRO...",
        "....EEEWWWWWWWO...",
        ".CC...EEEE..CC....",
        ".......E..E.......",
      ],
      blink: [
        "....EEEEEE........",
        "..EECCCCCCEE......",
        ".EECCCEEEEEEWWO...",
        ".EEEEEECCCCCCWWO..",
        "..EEEEERRRRRRRO...",
        "...EEEWWWWWWWWO...",
        "..CC..EEEE..CC....",
        "......E..E........",
      ],
      action: [
        "....CCCCCC........",
        "..EECCCCCCEE......",
        ".EECYKEEEEEEWWWO..",
        ".EEEEEERRRRRRRRO..",
        "..EEEEERRRRRRRRO..",
        "...EEEWWWWWWWWWO..",
        ".CC...EEEE...CC...",
        ".....E....E.......",
      ],
    },
  },
  {
    id: "pteranodon",
    num: 4,
    name: "Pteranodon",
    habitat: "AIR",
    tagline: "High-altitude sky scout watching PRs and CI pipelines.",
    animStyle: "wing_soar",
    animLabel: "Crested Wing Flap",
    frames: {
      idle: [
        "......AA..........",
        ".BB..OOYYAAA......",
        "BOOOOOOYKOOOOOO...",
        "..BOOOOOOOOOOB....",
        "...DDDDDDDDDD.....",
        ".....OO..OO.......",
        ".....Y....Y.......",
        "..................",
      ],
      animA: [
        ".BB...AA.....BB...",
        "BOOO.OOYYAAA.OOOB.",
        ".BOOOOOOYKOOOOOB..",
        "...OOOOOOOOOOO....",
        ".....DDDDDDD......",
        "......O...O.......",
        "......Y...Y.......",
        "..................",
      ],
      blink: [
        "......AA..........",
        ".BB..OOYYAAA......",
        "BOOOOOODDOOOOOO...",
        "..BOOOOOOOOOOB....",
        "...DDDDDDDDDD.....",
        ".....OO..OO.......",
        ".....Y....Y.......",
        "..................",
      ],
      action: [
        "BB....AA.......BB.",
        "BOOOO.OOYYAA.OOOOB",
        "..BOOOOOOYKOOOOB..",
        "....OOOOOOOOOO....",
        ".....DDDDDDDD.....",
        "....OO....OO......",
        "....Y......Y......",
        "..................",
      ],
    },
  },
  {
    id: "spinosaurus",
    num: 5,
    name: "Spinosaurus",
    habitat: "LAND",
    tagline: "Serrated-sail powerhouse for multi-file refactors.",
    animStyle: "sail_stalk",
    animLabel: "Sail Ripple & Prowl",
    frames: {
      idle: [
        "...AA.AA.AA.......",
        "..DOOOOOOOOD......",
        ".DOOOOOOOOBOYKOO..",
        ".OOOOOOOOOOWWWWWO.",
        "..DDDDDDDDORRRRRO.",
        "..OOO.OOO..WWWWWO.",
        "..DD...DD.........",
        "..WW...WW.........",
      ],
      animA: [
        "....AA.AA.AA......",
        "..DOOOOOOOOD......",
        ".DOOOOOOOOBOYKOO..",
        ".OOOOOOOOOOWWWWWO.",
        "..DDDDDDDDORRRRRO.",
        "...OO..OO..WWWWWO.",
        "..DD....DD........",
        "..WW....WW........",
      ],
      blink: [
        "...AA.AA.AA.......",
        "..DOOOOOOOOD......",
        ".DOOOOOOOOBODDOO..",
        ".OOOOOOOOOOWWWWWO.",
        "..DDDDDDDDORRRRRO.",
        "..OOO.OOO..WWWWWO.",
        "..DD...DD.........",
        "..WW...WW.........",
      ],
      action: [
        "...RR.RR.RR.......",
        "..DOOOOOOOOD......",
        ".DOOOOOOOOBOYKOO..",
        ".OOOOOOOOOOWWWWWO.",
        "..DDDDDDDDRRRRRRO.",
        "..OOO.OOO.RRRRRRO.",
        "..DD...DD..WWWWWO.",
        "..WW...WW.........",
      ],
    },
  },
  {
    id: "emperor-scorpion",
    num: 6,
    name: "Emperor Scorpion",
    habitat: "LAND",
    tagline: "Zero-trust pincer guard defending secrets and hooks.",
    animStyle: "stinger_twitch",
    animLabel: "Pincer Clip & Stinger Twitch",
    frames: {
      idle: [
        "..........BBB.....",
        ".........BO..O....",
        "..GG.....G...O....",
        ".G..G.GGGGGGGO....",
        ".G..GGGGKYGGGG....",
        "..GGGGGGGGGGGG....",
        "...G.G.G..G.G.....",
        "..G..G.G..G..G....",
      ],
      animA: [
        ".........BBB......",
        "........BO..O.....",
        ".GG.....G...O.....",
        "G..G..GGGGGGGO....",
        "G..G.GGGKYGGGG....",
        ".GGGGGGGGGGGGG....",
        "..G.G.G...G.G.....",
        ".G..G.G...G..G....",
      ],
      blink: [
        "..........BBB.....",
        ".........BO..O....",
        "..GG.....G...O....",
        ".G..G.GGGGGGGO....",
        ".G..GGGGGGGGGG....",
        "..GGGGGGGGGGGG....",
        "...G.G.G..G.G.....",
        "..G..G.G..G..G....",
      ],
      action: [
        ".........RRRR.....",
        "........BO..O.....",
        "GG......G...O.....",
        "G.G...GGGGGGGO....",
        "GG..GGGGKYGGGG....",
        "..GGGGGGGGGGGG....",
        "..G.G.G...G.G.....",
        ".G..G.G...G..G....",
      ],
    },
  },
  {
    id: "obsidian-wyvern",
    num: 7,
    name: "Obsidian Wyvern",
    habitat: "AIR",
    tagline: "Horned swarm guardian with glowing olive fire.",
    animStyle: "wyvern_flap",
    animLabel: "Horned Hover & Glow",
    frames: {
      idle: [
        "...AA......AA.....",
        "..GGGGGGGGGGGG....",
        ".GGGGOKGGKOGGGG...",
        "GGGGGGGGGGGGGGGG..",
        "G..GGGOOOOGGG..G..",
        "...GGGWWWWGGG.....",
        "....GG....GG......",
        "...AA......AA.....",
      ],
      animA: [
        ".G.AA......AA.G...",
        "GG.GGGGGGGGGG.GG..",
        "GGGG.OKGGKO.GGGG..",
        ".GGGGGGGGGGGGGG...",
        "...GGGOOOOGGG.....",
        "...GGGWWWWGGG.....",
        "....GG....GG......",
        "...AA......AA.....",
      ],
      blink: [
        "...AA......AA.....",
        "..GGGGGGGGGGGG....",
        ".GGGGGGGGGGGGGG...",
        "GGGGGGGGGGGGGGGG..",
        "G..GGGOOOOGGG..G..",
        "...GGGWWWWGGG.....",
        "....GG....GG......",
        "...AA......AA.....",
      ],
      action: [
        "...YY......YY.....",
        "..GGGGGGGGGGGG....",
        "GGGGGOKGGKOGGGGG..",
        "GGG.GGGGGGGG.GGG..",
        "....GGBBBBG..BBB..",
        "...GGGWWWWG.BOOB..",
        "....GG....GG......",
        "...YY......YY.....",
      ],
    },
  },
  {
    id: "armored-pangolin",
    num: 8,
    name: "Armored Pangolin",
    habitat: "LAND",
    tagline: "Curls cleanly into an unbreakable shadow worktree.",
    animStyle: "scale_roll",
    animLabel: "Armor Tuck & Roll",
    frames: {
      idle: [
        ".....DDDDDD.......",
        "...DDOOBBOODD.....",
        "..QQOODDOODDOO....",
        ".QQKOOOOOOOOOOD...",
        ".QQQQDDDDDDDDDD...",
        "..QQ..DD...DD.....",
        "......QQ...QQ.....",
        "..................",
      ],
      animA: [
        "......DDDDDD......",
        "....DDOOBBOODD....",
        "..QQOODDOODDOO....",
        ".QQKOOOOOOOOOODD..",
        ".QQQQDDDDDDDDDD...",
        "...QQ..DD...DD....",
        ".......QQ...QQ....",
        "..................",
      ],
      blink: [
        ".....DDDDDD.......",
        "...DDOOBBOODD.....",
        "..QQOODDOODDOO....",
        ".QQQOOOOOOOOOOD...",
        ".QQQQDDDDDDDDDD...",
        "..QQ..DD...DD.....",
        "......QQ...QQ.....",
        "..................",
      ],
      action: [
        ".....BBBBBB.......",
        "...BBOODDOOBB.....",
        "..DOODDOODDOOD....",
        ".DOOBBDOOBBDOOD...",
        "..DDDDDDDDDDDD....",
        "....DDDDDDDD......",
        "..................",
        "..................",
      ],
    },
  },
  {
    id: "luna-moth",
    num: 9,
    name: "Luna Moth",
    habitat: "AIR",
    tagline: "Calm matte-olive nocturnal wingman for deep work.",
    animStyle: "moth_flutter",
    animLabel: "Feathered Wing Flutter",
    frames: {
      idle: [
        ".....AA..AA.......",
        ".BBBB.GGGG.BBBB...",
        "BOOOOOOKKOOOOOOB..",
        ".BOOOOGGGGOOOOB...",
        "..DDDOOOOOODDD....",
        "...DD.GGGG.DD.....",
        "...B........B.....",
        "..................",
      ],
      animA: [
        ".....AA..AA.......",
        "..BBB.GGGG.BBB....",
        "..BOOOOKKOOOOB....",
        "..BOOOOGGGOOOB....",
        "...DDDOOOODDD.....",
        "....D.GGGG.D......",
        "....B......B......",
        "..................",
      ],
      blink: [
        ".....AA..AA.......",
        ".BBBB.GGGG.BBBB...",
        "BOOOOOGGGGOOOOOB..",
        ".BOOOOGGGGOOOOB...",
        "..DDDOOOOOODDD....",
        "...DD.GGGG.DD.....",
        "...B........B.....",
        "..................",
      ],
      action: [
        ".....YY..YY.......",
        "BBBB..GGGG..BBBB..",
        "BOOOOOOKKOOOOOOB..",
        "BOOOOYGGGGYOOOOB..",
        "..DDDOOOOOODDD....",
        "..DD..GGGG..DD....",
        "..B..........B....",
        "..................",
      ],
    },
  },
  {
    id: "manta-ray",
    num: 10,
    name: "Manta Ray",
    habitat: "WATER",
    tagline: "Zero-friction stealth glider across multi-repo diffs.",
    animStyle: "manta_glide",
    animLabel: "Wingtip Wave Glide",
    frames: {
      idle: [
        "......CCCC........",
        "...CCCEEEECCC.....",
        ".CCEEOOKKOOCEECC..",
        "CEEEEOOOOOOEEEEEC.",
        "...CCEEEEEECC.....",
        ".....CEEEEC.......",
        ".......CC.........",
        ".......C..........",
      ],
      animA: [
        ".C....CCCC.....C..",
        "CC..CCEEEECC...CC.",
        ".CCEEOOKKOOCEECC..",
        "..EEEEOOOOOEEEE...",
        "....CCEEEECC......",
        ".....CEEEEC.......",
        ".......CC.........",
        "........C.........",
      ],
      blink: [
        "......CCCC........",
        "...CCCEEEECCC.....",
        ".CCEEOOOOOOCEECC..",
        "CEEEEOOOOOOEEEEEC.",
        "...CCEEEEEECC.....",
        ".....CEEEEC.......",
        ".......CC.........",
        ".......C..........",
      ],
      action: [
        "......BBBB........",
        "...CCCEEEECCC.....",
        ".CCEEOKKKKOCEECC..",
        "CEEEEOOBBOOEEEEEC.",
        "...CCEEEEEECC.....",
        ".....CEEEEC.......",
        "......C..C........",
        ".......CC.........",
      ],
    },
  },
  {
    id: "axolotl",
    num: 11,
    name: "Axolotl",
    habitat: "WATER",
    tagline: "Self-healing CI companion with bright coral gills.",
    animStyle: "gill_wiggle",
    animLabel: "Coral Gill Pulse & Float",
    frames: {
      idle: [
        ".R..QQQQQQ..R.....",
        "RR.QQKQQKQQ.RR....",
        ".R.QQPWWPQQ.R.....",
        "...QQOOOOQQ.......",
        "..QQOOOOOOQQ......",
        "...QQ....QQ.......",
        "...QQ....QQ.......",
        "..................",
      ],
      animA: [
        "R...QQQQQQ...R....",
        ".RRQQKQQKQQRR.....",
        "R..QQPWWPQQ..R....",
        "...QQOOOOQQ.......",
        "..QQOOOOOOQQ......",
        "....QQ..QQ........",
        "...QQ....QQ.......",
        "..................",
      ],
      blink: [
        ".R..QQQQQQ..R.....",
        "RR.QQQQQQQQ.RR....",
        ".R.QQPWWPQQ.R.....",
        "...QQOOOOQQ.......",
        "..QQOOOOOOQQ......",
        "...QQ....QQ.......",
        "...QQ....QQ.......",
        "..................",
      ],
      action: [
        ".P..QQQQQQ..P.....",
        "PP.QQKPPKQQ.PP....",
        ".P.QQPRRPQQ.P.....",
        "..QQOOOOOOQQ......",
        "..QQOOBBOOQQ......",
        "...QQ....QQ.......",
        "....QQ..QQ........",
        "..................",
      ],
    },
  },
  {
    id: "neon-jellyfish",
    num: 12,
    name: "Neon Jellyfish",
    habitat: "WATER",
    tagline: "Bioluminescent observer streaming Always-On Dot pulses.",
    animStyle: "tentacle_float",
    animLabel: "Bell Pulse & Drift",
    frames: {
      idle: [
        "....CCCCCCCC......",
        "..CCBBBBBBBBCC....",
        ".CCBOOKKKKOOBCC...",
        ".CCBOOOOOOOOBCC...",
        "..EEEEEEEEEEEE....",
        "...C..E..C..E.....",
        "..C...E...C..E....",
        "...B.......B......",
      ],
      animA: [
        ".....CCCCCC.......",
        "...CCBBBBBBCC.....",
        "..CCBOOKKKOOBCC...",
        "..CCBOOOOOOOBCC...",
        "...EEEEEEEEEE.....",
        "..C...E..C...E....",
        "...C..E...C..E....",
        "....B......B......",
      ],
      blink: [
        "....CCCCCCCC......",
        "..CCBBBBBBBBCC....",
        ".CCBOOOOOOOOBCC...",
        ".CCBOOOOOOOOBCC...",
        "..EEEEEEEEEEEE....",
        "...C..E..C..E.....",
        "..C...E...C..E....",
        "...B.......B......",
      ],
      action: [
        "....BBBBBBBB......",
        "..CCVVVVVVVVCC....",
        ".CCBOOKKKKOOBCC...",
        ".CCVVOOOOOOVVCC...",
        "..CCCCCCCCCCCC....",
        "..B..C..B..C......",
        "...B..C..B..C.....",
        "..B..........B....",
      ],
    },
  },
  {
    id: "fruit-bat",
    num: 13,
    name: "Fruit Bat",
    habitat: "AIR",
    tagline: "Dark-mode native scout hovering silently over diffs.",
    animStyle: "bat_hover",
    animLabel: "Ear Twitch & Hover",
    frames: {
      idle: [
        "....G......G......",
        ".G..GGGGGGGG..G...",
        "GG.GGGOKKOGGG.GG..",
        "GGGGGGGGGGGGGGGG..",
        ".GG.GGGWWGGG.GG...",
        "....GGGGGGGG......",
        ".....G....G.......",
        "..................",
      ],
      animA: [
        "....G......G......",
        "GG..GGGGGGGG..GG..",
        ".GGGGGOKKOGGGGG...",
        "..GGGGGGGGGGGG....",
        "....GGGWWGGG......",
        "....GGGGGGGG......",
        ".....G....G.......",
        "..................",
      ],
      blink: [
        "....G......G......",
        ".G..GGGGGGGG..G...",
        "GG.GGGGGGGGGG.GG..",
        "GGGGGGGGGGGGGGGG..",
        ".GG.GGGWWGGG.GG...",
        "....GGGGGGGG......",
        ".....G....G.......",
        "..................",
      ],
      action: [
        "....Y......Y......",
        "GGG.GGGGGGGG.GGG..",
        "GGGGGGOKKOGGGGGG..",
        ".GG.GGGGGGGG.GG...",
        "....GGGRRGGG......",
        "....GGGGGGGG......",
        ".....Y....Y.......",
        "..................",
      ],
    },
  },
  {
    id: "obsidian-wolf",
    num: 14,
    name: "Obsidian Wolf Pup",
    habitat: "LAND",
    tagline: "Loyal pack tracker with bright matte-olive eyes.",
    animStyle: "tail_wag",
    animLabel: "Tail Wag & Happy Hop",
    frames: {
      idle: [
        "..GG......GG......",
        "..GGGGGGGGGG......",
        "..GGOKGGKOGG......",
        "..GGGQQQQGGG..G...",
        "...GGQQQQGG..G....",
        "...GGGGGGGGGG.....",
        "...GG......GG.....",
        "...QQ......QQ.....",
      ],
      animA: [
        "..GG......GG......",
        "..GGGGGGGGGG......",
        "..GGOKGGKOGG...G..",
        "..GGGQQQQGGG..G...",
        "...GGQQQQGGGG.....",
        "...GGGGGGGGGG.....",
        "..GG........GG....",
        "..QQ........QQ....",
      ],
      blink: [
        "..GG......GG......",
        "..GGGGGGGGGG......",
        "..GGGGGGGGGG......",
        "..GGGQQQQGGG..G...",
        "...GGQQQQGG..G....",
        "...GGGGGGGGGG.....",
        "...GG......GG.....",
        "...QQ......QQ.....",
      ],
      action: [
        "..BB......BB......",
        "..GGGGGGGGGG......",
        "..GGBKGGKBGG...B..",
        "..GGGQQQQGGG..G...",
        "...GGQRRQGGGG.....",
        "...GGGGGGGGGG.....",
        "..GG........GG....",
        "..QQ........QQ....",
      ],
    },
  },
  {
    id: "capybara",
    num: 15,
    name: "Capybara",
    habitat: "LAND",
    tagline: "Unbothered zen companion balancing a calm olive orb.",
    animStyle: "zen_bob",
    animLabel: "Orb Balance & Slow Blink",
    frames: {
      idle: [
        "......BOO.........",
        "....NNNNNNNN......",
        "..NNTTNNNNTTNN....",
        ".NNKNNNNNNNNKNN...",
        ".NNNNNNKKNNNNNN...",
        "..NNNNNNNNNNNN....",
        "...NN......NN.....",
        "...TT......TT.....",
      ],
      animA: [
        "......OBO.........",
        "....NNNNNNNN......",
        "..NNTTNNNNTTNN....",
        ".NNKNNNNNNNNKNN...",
        ".NNNNNNKKNNNNNN...",
        "..NNNNNNNNNNNN....",
        "....NN....NN......",
        "....TT....TT......",
      ],
      blink: [
        "......BOO.........",
        "....NNNNNNNN......",
        "..NNTTNNNNTTNN....",
        ".NNNNNNNNNNNNNN...",
        ".NNNNNNKKNNNNNN...",
        "..NNNNNNNNNNNN....",
        "...NN......NN.....",
        "...TT......TT.....",
      ],
      action: [
        "......BBB.........",
        "....NNNNNNNN......",
        "..NNTTNNNNTTNN....",
        ".NNBNNNNNNNNBNN...",
        ".NNNNNNPPNNNNNN...",
        "..NNNNNNNNNNNN....",
        "...NN......NN.....",
        "...TT......TT.....",
      ],
    },
  },
];

function hexToRgb(hex) {
  const clean = String(hex || "#A3C952").replace("#", "");
  return [
    parseInt(clean.slice(0, 2), 16) || 0,
    parseInt(clean.slice(2, 4), 16) || 0,
    parseInt(clean.slice(4, 6), 16) || 0,
  ];
}

/**
 * Renders any companion frame as crisp 24-bit ANSI half-blocks (`▀`) for terminal previews.
 */
export function renderCompanionAnsi(companionOrId, frameName = "idle") {
  const comp =
    typeof companionOrId === "string"
      ? SAFE_COMPANIONS.find((c) => c.id === companionOrId) || SAFE_COMPANIONS[0]
      : companionOrId || SAFE_COMPANIONS[0];
  const rows = comp.frames?.[frameName] || comp.frames?.idle || [];
  const lines = [];
  for (let y = 0; y < rows.length; y += 2) {
    const top = rows[y] || "";
    const bot = rows[y + 1] || "";
    const width = Math.max(top.length, bot.length);
    let line = "";
    for (let x = 0; x < width; x++) {
      const tc = SPRITE_PALETTE[top[x] || "."];
      const bc = SPRITE_PALETTE[bot[x] || "."];
      if (!tc && !bc) {
        line += " ";
      } else if (tc && !bc) {
        const [r, g, b] = hexToRgb(tc);
        line += `\x1b[38;2;${r};${g};${b}m▀\x1b[0m`;
      } else if (!tc && bc) {
        const [r, g, b] = hexToRgb(bc);
        line += `\x1b[38;2;${r};${g};${b}m▄\x1b[0m`;
      } else {
        const [tr, tg, tb] = hexToRgb(tc);
        const [br, bg, bb] = hexToRgb(bc);
        line += `\x1b[38;2;${tr};${tg};${tb};48;2;${br};${bg};${bb}m▀\x1b[0m`;
      }
    }
    lines.push(line);
  }
  return lines;
}

function mirrorCompanionToWindows(payload) {
  if (process.platform !== "linux") return;
  try {
    const usersDir = "/mnt/c/Users";
    if (!fs.existsSync(usersDir)) return;
    for (const entry of fs.readdirSync(usersDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      if (["Public", "Default", "Default User", "All Users"].includes(entry.name)) continue;
      const winSsanj = path.join(usersDir, entry.name, ".ssanj");
      if (fs.existsSync(winSsanj)) {
        fs.writeFileSync(path.join(winSsanj, "companion.json"), JSON.stringify(payload, null, 2) + "\n", "utf8");
        const bsPath = path.join(winSsanj, "buddy-status.json");
        if (fs.existsSync(bsPath)) {
          try {
            const bs = JSON.parse(fs.readFileSync(bsPath, "utf8"));
            bs.companionId = payload.selectedId;
            bs.companionName = payload.selectedName;
            bs.companionAnimation = payload.animStyle;
            fs.writeFileSync(bsPath, JSON.stringify(bs, null, 2) + "\n", "utf8");
          } catch {}
        }
      }
    }
  } catch {}
}

export class CompanionEngine {
  constructor(opts = {}) {
    this.ssanjHome = opts.ssanjHome || path.join(os.homedir(), ".ssanj");
    this.storePath = opts.storePath || path.join(this.ssanjHome, "companion.json");
  }

  listCompanions() {
    return SAFE_COMPANIONS.map(({ id, num, name, habitat, tagline, animStyle, animLabel }) => ({
      id,
      num,
      name,
      habitat,
      tagline,
      animStyle,
      animLabel,
    }));
  }

  getSelected() {
    let selectedId = "apex-croc";
    try {
      if (fs.existsSync(this.storePath)) {
        const parsed = JSON.parse(fs.readFileSync(this.storePath, "utf8"));
        if (parsed?.selectedId && SAFE_COMPANIONS.some((c) => c.id === parsed.selectedId)) {
          selectedId = parsed.selectedId;
        }
      }
    } catch {}
    return SAFE_COMPANIONS.find((c) => c.id === selectedId) || SAFE_COMPANIONS[0];
  }

  select(idOrNumOrName) {
    const raw = String(idOrNumOrName || "").trim().toLowerCase();
    const numVal = Number(raw);
    const match = SAFE_COMPANIONS.find(
      (c) =>
        c.id === raw ||
        (Number.isInteger(numVal) && c.num === numVal) ||
        c.name.toLowerCase() === raw ||
        c.name.toLowerCase().includes(raw),
    );
    if (!match) {
      throw new Error(`Desktop companion '${idOrNumOrName}' not found (choose 1-${SAFE_COMPANIONS.length} or id).`);
    }

    const payload = {
      selectedId: match.id,
      selectedNum: match.num,
      selectedName: match.name,
      animStyle: match.animStyle,
      animLabel: match.animLabel,
      updatedAt: new Date().toISOString(),
    };
    fs.mkdirSync(this.ssanjHome, { recursive: true });
    fs.writeFileSync(this.storePath, JSON.stringify(payload, null, 2) + "\n", { mode: 0o600 });

    const bsPath = path.join(this.ssanjHome, "buddy-status.json");
    try {
      const bs = fs.existsSync(bsPath) ? JSON.parse(fs.readFileSync(bsPath, "utf8")) : {};
      bs.companionId = match.id;
      bs.companionName = match.name;
      bs.companionAnimation = match.animStyle;
      fs.writeFileSync(bsPath, JSON.stringify(bs, null, 2) + "\n", "utf8");
    } catch {}

    mirrorCompanionToWindows(payload);
    return { companion: match, state: payload };
  }
}
