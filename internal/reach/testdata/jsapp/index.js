const _ = require('lodash');
const { merge } = require('deep-merge');
import axios from 'axios';
import { parse as parseQS } from 'qs';
import 'side-effect';
const minimist = require('minimist');

_.template('<%= x %>');
parseQS(window.location.search);
console.log(axios.defaults);
