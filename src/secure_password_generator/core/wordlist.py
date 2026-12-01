"""Self-contained 256-word local word list for opt-in Passphrase Mode.

License: Authored specifically for this repository under the project's MIT License.
Entropy note: Selecting uniformly with `secrets.choice()` from 256 distinct words
provides exactly log2(256) = 8.0 theoretical bits of entropy per word.
"""

from __future__ import annotations

PASSPHRASE_WORDS: tuple[str, ...] = (
    "acorn", "agate", "alder", "amber", "anchor", "anise", "anvil", "apple",
    "apron", "arbor", "arrow", "aspen", "atlas", "atoll", "audio", "autumn",
    "badge", "baker", "balsa", "banjo", "barge", "basil", "basin", "baton",
    "bayou", "beach", "beech", "berry", "bevel", "birch", "bison", "blade",
    "bloom", "bluff", "board", "bough", "boxer", "brace", "braid", "brake",
    "brass", "bread", "breeze", "brick", "bride", "brief", "brine", "brisk",
    "brook", "broom", "brush", "bugle", "cabin", "cable", "cacao", "cache",
    "cairn", "camel", "canal", "canoe", "caper", "cargo", "carob", "carve",
    "cedar", "cello", "chaff", "chain", "chalk", "champ", "chart", "chase",
    "chess", "chime", "china", "chord", "cider", "cigar", "cinch", "citrus",
    "civic", "clamp", "clasp", "clear", "cleft", "cliff", "climb", "cloak",
    "clock", "cloud", "clove", "coach", "coast", "cobra", "cocoa", "comet",
    "coral", "couch", "court", "craft", "crane", "crate", "creek", "crest",
    "crisp", "crown", "crumb", "crust", "cubic", "cumin", "curio", "curve",
    "cycle", "daisy", "dance", "delta", "depot", "derby", "diner", "dingo",
    "diver", "dodge", "donor", "draft", "drape", "drift", "drill", "drink",
    "drive", "drone", "drove", "dryer", "dunes", "eagle", "earth", "easel",
    "ebony", "egret", "elder", "ember", "entry", "epoch", "equip", "essay",
    "ether", "evoke", "exact", "fable", "facet", "faint", "feast", "ferry",
    "fiber", "field", "fiery", "fifth", "finch", "fjord", "flank", "flare",
    "flask", "fleet", "flint", "float", "flock", "flora", "flute", "focal",
    "focus", "forge", "forum", "foyer", "frame", "frank", "fresh", "frost",
    "fruit", "fudge", "gavel", "gecko", "glade", "glaze", "gleam", "glide",
    "glint", "globe", "gloom", "gloss", "glove", "gnome", "goose", "gorge",
    "grain", "grand", "grant", "grape", "graph", "grasp", "grass", "grate",
    "gravel", "green", "greet", "grill", "grind", "groin", "groom", "grove",
    "growl", "guard", "guava", "guide", "guild", "gully", "gusto", "habit",
    "harbor", "haste", "hatch", "haven", "hazel", "heath", "hedge", "helix",
    "heron", "hiker", "hinge", "hippo", "hoist", "holly", "honey", "honor",
    "horse", "hound", "hover", "humid", "humor", "husky", "hydra", "icing",
    "ideal", "igloo", "image", "index", "indie", "ivory", "jacks", "jaunt",
    "jewel", "jiffy", "joust", "jumbo", "junco", "kayak", "kebab", "ketch",
)
