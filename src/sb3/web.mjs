import {openSb3} from './chat.mjs';
import {createPeer} from './protocol.mjs';
import {bindChannel} from './channel.mjs';
export async function webPeer(role,pc){
    const peer=await createPeer(role);
    return {...peer,bind:dc=>bindChannel(peer,pc,dc,role)};
}
export function openWebSb3(invitation,prepareIce,groups){
    return openSb3(webPeer,invitation,prepareIce,groups);
}
