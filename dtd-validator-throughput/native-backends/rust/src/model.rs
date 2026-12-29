use super::g;

pub(super) fn step(state: u32, sym: u16) -> Option<u32> {
    let (lo, hi) = (g::TRANS_OFF[state as usize] as usize, g::TRANS_OFF[state as usize + 1] as usize);
    let syms = &g::TRANS_SYM[lo..hi];
    syms.binary_search(&sym).ok().map(|i| g::TRANS_NEXT[lo + i])
}

pub(super) fn accepting(state: u32) -> bool {
    g::STATE_FINAL[state as usize]
}

pub(super) fn attribute(al: usize, aid: u16) -> Option<u16> {
    let decls = &g::ALIST[g::ALIST_OFF[al] as usize..g::ALIST_OFF[al + 1] as usize];
    decls.iter().copied().find(|&d| g::AD_ATTR[d as usize] == aid)
}
