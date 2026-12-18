import {describe,it,expect} from 'vitest';
import {isFollowingLatest,profileFor,selectionFor} from './live-data';
describe('viewport following and legacy profiles',()=>{
 it('follows only near the latest event',()=>{
  expect(isFollowingLatest(600,400,1000)).toBe(true);
  expect(isFollowingLatest(540,400,1000)).toBe(true);
  expect(isFollowingLatest(20,400,1000)).toBe(false);
  expect(isFollowingLatest(0,800,400)).toBe(true);
 });
 it('round-trips every supported combination',()=>{
  for(const model of ['gemini','scripted'])for(const environment of ['local','windows'])expect(selectionFor(profileFor(model,environment))).toEqual({model,environment});
 });
});
