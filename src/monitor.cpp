#include <Arduino.h>
#include <WiFi.h>
#include "mbedtls/md.h"
#include "HTTPClient.h"
#include <NTPClient.h>
#include <WiFiUdp.h>
#include <list>
#include <mutex>
#include "mining.h"
#include "utils.h"
#include "monitor.h"
#include "drivers/storage/storage.h"
#include "drivers/devices/device.h"

extern uint32_t templates;
extern uint32_t hashes;
extern uint32_t Mhashes;
extern uint32_t totalKHashes;
extern uint32_t elapsedKHs;
extern uint64_t upTime;

extern uint32_t shares; // increase if blockhash has 32 bits of zeroes
extern uint32_t valids; // increased if blockhash <= targethalfshares

extern double best_diff; // track best diff

extern monitor_data mMonitor;

//from saved config
extern TSettings Settings; 
bool invertColors = false;

WiFiUDP ntpUDP;
NTPClient timeClient(ntpUDP, "europe.pool.ntp.org", 3600, 60000);
unsigned int bitcoin_price=0;
String current_block = "793261";
global_data gData;
pool_data pData;
String poolAPIUrl;

// Guards the shared chain-data (current_block, gData, pData) that the background
// runAPICaller task writes and the display task reads.
static std::mutex s_apiMtx;


void setup_monitor(void){
    /******** TIME ZONE SETTING *****/

    timeClient.begin();
    
    // Adjust offset depending on your zone
    // GMT +2 in seconds (zona horaria de Europa Central)
    timeClient.setTimeOffset(3600 * Settings.Timezone);

    Serial.println("TimeClient setup done");
#ifdef SCREEN_WORKERS_ENABLE
    poolAPIUrl = getPoolAPIUrl();
    Serial.println("poolAPIUrl: " + poolAPIUrl);
#endif
}

unsigned long mGlobalUpdate =0;

// Called only from runAPICaller (background). Writes gData under s_apiMtx.
void updateGlobalData(void){

    if((mGlobalUpdate == 0) || (millis() - mGlobalUpdate > UPDATE_Global_min * 60 * 1000)){

        if (WiFi.status() != WL_CONNECTED) return;

        //Make first API call to get global hash and current difficulty
        HTTPClient http;
        http.setTimeout(8000);
        try {
        http.begin(getGlobalHash);
        int httpCode = http.GET();

        if (httpCode == HTTP_CODE_OK) {
            String payload = http.getString();

            StaticJsonDocument<1024> doc;
            deserializeJson(doc, payload);
            String temp = "";
            String gh, gd;
            if (doc.containsKey("currentHashrate")) temp = String(doc["currentHashrate"].as<float>());
            if(temp.length()>18 + 3) //Exahashes more than 18 digits + 3 digits decimals
              gh = temp.substring(0,temp.length()-18 - 3);
            if (doc.containsKey("currentDifficulty")) temp = String(doc["currentDifficulty"].as<float>());
            if(temp.length()>10 + 3){ //Terahash more than 10 digits + 3 digit decimals
              temp = temp.substring(0,temp.length()-10 - 3);
              gd = temp.substring(0,temp.length()-2) + "." + temp.substring(temp.length()-2,temp.length()) + "T";
            }
            doc.clear();
            {
              std::lock_guard<std::mutex> lk(s_apiMtx);
              if (gh.length()) gData.globalHash = gh;
              if (gd.length()) gData.difficulty = gd;
            }

            mGlobalUpdate = millis();
        }
        http.end();


        //Make third API call to get fees
        http.begin(getFees);
        httpCode = http.GET();

        if (httpCode == HTTP_CODE_OK) {
            String payload = http.getString();

            StaticJsonDocument<1024> doc;
            deserializeJson(doc, payload);
            std::lock_guard<std::mutex> lk(s_apiMtx);
            if (doc.containsKey("halfHourFee")) gData.halfHourFee = doc["halfHourFee"].as<int>();
#ifdef SCREEN_FEES_ENABLE
            if (doc.containsKey("fastestFee"))  gData.fastestFee = doc["fastestFee"].as<int>();
            if (doc.containsKey("hourFee"))     gData.hourFee = doc["hourFee"].as<int>();
            if (doc.containsKey("economyFee"))  gData.economyFee = doc["economyFee"].as<int>();
            if (doc.containsKey("minimumFee"))  gData.minimumFee = doc["minimumFee"].as<int>();
#endif
            doc.clear();

            mGlobalUpdate = millis();
        }

        http.end();
        } catch(...) {
          Serial.println("Global data HTTP error caught");
          http.end();
        }
    }
}

unsigned long mHeightUpdate = 0;

// Called only from runAPICaller (background).
void fetchBlockHeight(void){

    if(!((mHeightUpdate == 0) || (millis() - mHeightUpdate > UPDATE_Height_min * 60 * 1000)))
        return;
    if (WiFi.status() != WL_CONNECTED) return;

    HTTPClient http;
    http.setTimeout(8000);
    try {
    http.begin(getHeightAPI);
    int httpCode = http.GET();

    if (httpCode == HTTP_CODE_OK) {
        String payload = http.getString();
        payload.trim();
        if (payload.length() && payload.length() < 12) {
            std::lock_guard<std::mutex> lk(s_apiMtx);
            current_block = payload;
        }
        mHeightUpdate = millis();
    }
    http.end();
    } catch(...) {
      Serial.println("Height HTTP error caught");
      http.end();
    }
}

// Display-side: never touches the network.
String getBlockHeight(void){
  std::lock_guard<std::mutex> lk(s_apiMtx);
  return current_block;
}

unsigned long mBTCUpdate = 0;

// Called only from runAPICaller (background).
void fetchBTCprice(void){

    if(!((mBTCUpdate == 0) || (millis() - mBTCUpdate > UPDATE_BTC_min * 60 * 1000)))
        return;
    if (WiFi.status() != WL_CONNECTED) return;

    HTTPClient http;
    http.setTimeout(8000);

    try {
    http.begin(getBTCAPI);
    int httpCode = http.GET();

    if (httpCode == HTTP_CODE_OK) {
        String payload = http.getString();

        StaticJsonDocument<1024> doc;
        deserializeJson(doc, payload);

        if (doc.containsKey("bitcoin") && doc["bitcoin"].containsKey("usd")) {
            bitcoin_price = doc["bitcoin"]["usd"]; // 32-bit store, no lock needed
        }

        doc.clear();

        mBTCUpdate = millis();
    }

    http.end();
    } catch(...) {
      Serial.println("BTC price HTTP error caught");
      http.end();
    }
}

// Display-side: never touches the network.
String getBTCprice(void){
  static char price_buffer[16];
  snprintf(price_buffer, sizeof(price_buffer), "$%u", bitcoin_price);
  return String(price_buffer);
}

unsigned long mTriggerUpdate = 0;
unsigned long initialMillis = millis();
unsigned long initialTime = 0;
unsigned long mPoolUpdate = 0;

// NTP sync - called only from runAPICaller (background). timeClient.update()
// can block up to ~1s, so it must not run on the display task.
void fetchTime(void){
  if(!((mTriggerUpdate == 0) || (millis() - mTriggerUpdate > UPDATE_PERIOD_h * 60 * 60 * 1000)))
    return;
  if(WiFi.status() != WL_CONNECTED) return;
  if(timeClient.update()) {
    std::lock_guard<std::mutex> lk(s_apiMtx);
    initialTime = timeClient.getEpochTime();
    mTriggerUpdate = millis();
    Serial.println("TimeClient NTP sync OK");
  }
}

void getTime(unsigned long* currentHours, unsigned long* currentMinutes, unsigned long* currentSeconds){

  unsigned long base, t0;
  { std::lock_guard<std::mutex> lk(s_apiMtx); base = initialTime; t0 = mTriggerUpdate; }

  // Not synced yet: count up from 00:00:00 so it is visibly "not real time"
  // rather than looking frozen.
  unsigned long currentTime = (t0 == 0) ? (millis() / 1000)
                                        : (base + (millis() - t0) / 1000);

  *currentHours = currentTime % 86400 / 3600;
  *currentMinutes = currentTime % 3600 / 60;
  *currentSeconds = currentTime % 60;
}

String getDate(){

  unsigned long base, t0;
  { std::lock_guard<std::mutex> lk(s_apiMtx); base = initialTime; t0 = mTriggerUpdate; }
  unsigned long currentTime = (t0 == 0) ? (millis() / 1000) : (base + (millis() - t0) / 1000);

  // Convierte la hora actual (epoch time) en una estructura tm
  struct tm *tm = localtime((time_t *)&currentTime);

  int year = tm->tm_year + 1900; // tm_year es el número de años desde 1900
  int month = tm->tm_mon + 1;    // tm_mon es el mes del año desde 0 (enero) hasta 11 (diciembre)
  int day = tm->tm_mday;         // tm_mday es el día del mes

  char currentDate[20];
  sprintf(currentDate, "%02d/%02d/%04d", tm->tm_mday, tm->tm_mon + 1, tm->tm_year + 1900);

  return String(currentDate);
}

String getTime(void){
  unsigned long currentHours, currentMinutes, currentSeconds;
  getTime(&currentHours, &currentMinutes, &currentSeconds);

  char LocalHour[10];
  sprintf(LocalHour, "%02d:%02d", currentHours, currentMinutes);
  
  String mystring(LocalHour);
  return LocalHour;
}

enum EHashRateScale
{
  HashRateScale_99KH,
  HashRateScale_999KH,
  HashRateScale_9MH
};

static EHashRateScale s_hashrate_scale = HashRateScale_99KH;
static uint32_t s_skip_first = 3;
static double s_top_hashrate = 0.0;

static std::list<double> s_hashrate_avg_list;
static double s_hashrate_summ = 0.0;
static uint8_t s_hashrate_recalc = 0;

String getCurrentHashRate(unsigned long mElapsed)
{
  double hashrate = (double)elapsedKHs * 1000.0 / (double)mElapsed;

  s_hashrate_summ += hashrate;
  s_hashrate_avg_list.push_back(hashrate);
  if (s_hashrate_avg_list.size() > 10)
  {
    s_hashrate_summ -= s_hashrate_avg_list.front();
    s_hashrate_avg_list.pop_front();
  }

  ++s_hashrate_recalc;
  if (s_hashrate_recalc == 0)
  {
    s_hashrate_summ = 0.0;
    for (auto itt = s_hashrate_avg_list.begin(); itt != s_hashrate_avg_list.end(); ++itt)
      s_hashrate_summ += *itt;
  }

  double avg_hashrate = s_hashrate_summ / (double)s_hashrate_avg_list.size();
  if (avg_hashrate < 0.0)
    avg_hashrate = 0.0;

  if (s_skip_first > 0)
  {
    s_skip_first--;
  } else
  {
    if (avg_hashrate > s_top_hashrate)
    {
      s_top_hashrate = avg_hashrate;
      if (avg_hashrate > 999.9)
        s_hashrate_scale = HashRateScale_9MH;
      else if (avg_hashrate > 99.9)
        s_hashrate_scale = HashRateScale_999KH;
    }
  }

  switch (s_hashrate_scale)
  {
    case HashRateScale_99KH:
      return String(avg_hashrate, 2);
    case HashRateScale_999KH:
      return String(avg_hashrate, 1);
    default:
      return String((int)avg_hashrate );
  }
}

mining_data getMiningData(unsigned long mElapsed)
{
  mining_data data;

  char best_diff_string[16] = {0};
  suffix_string(best_diff, best_diff_string, 16, 0);

  char timeMining[15] = {0};
  uint64_t tm = upTime;
  int secs = tm % 60;
  tm /= 60;
  int mins = tm % 60;
  tm /= 60;
  int hours = tm % 24;
  int days = tm / 24;
  sprintf(timeMining, "%01d  %02d:%02d:%02d", days, hours, mins, secs);

  data.completedShares = shares;
  data.totalMHashes = Mhashes;
  data.totalKHashes = totalKHashes;
  data.currentHashRate = getCurrentHashRate(mElapsed);
  data.templates = templates;
  data.bestDiff = best_diff_string;
  data.timeMining = timeMining;
  data.valids = valids;
  data.temp = String(temperatureRead(), 0);
  data.currentTime = getTime();

  return data;
}

clock_data getClockData(unsigned long mElapsed)
{
  clock_data data;

  data.completedShares = shares;
  data.totalKHashes = totalKHashes;
  data.currentHashRate = getCurrentHashRate(mElapsed);
  data.btcPrice = getBTCprice();
  data.blockHeight = getBlockHeight();
  data.currentTime = getTime();
  data.currentDate = getDate();

  return data;
}

clock_data_t getClockData_t(unsigned long mElapsed)
{
  clock_data_t data;

  data.valids = valids;
  data.currentHashRate = getCurrentHashRate(mElapsed);
  getTime(&data.currentHours, &data.currentMinutes, &data.currentSeconds);

  return data;
}

coin_data getCoinData(unsigned long mElapsed)
{
  coin_data data;

  // gData is refreshed by runAPICaller; snapshot it under the lock.
  global_data g;
  { std::lock_guard<std::mutex> lk(s_apiMtx); g = gData; }

  data.completedShares = shares;
  data.totalKHashes = totalKHashes;
  data.currentHashRate = getCurrentHashRate(mElapsed);
  data.btcPrice = getBTCprice();
  data.currentTime = getTime();
#ifdef SCREEN_FEES_ENABLE
  data.hourFee = String(g.hourFee);
  data.fastestFee = String(g.fastestFee);
  data.economyFee = String(g.economyFee);
  data.minimumFee = String(g.minimumFee);
#endif
  data.halfHourFee = String(g.halfHourFee) + " sat/vB";
  data.netwrokDifficulty = g.difficulty;
  data.globalHashRate = g.globalHash;
  data.blockHeight = getBlockHeight();

  unsigned long currentBlock = data.blockHeight.toInt();
  unsigned long remainingBlocks = (((currentBlock / HALVING_BLOCKS) + 1) * HALVING_BLOCKS) - currentBlock;
  data.progressPercent = (HALVING_BLOCKS - remainingBlocks) * 100 / HALVING_BLOCKS;
  data.remainingBlocks = String(remainingBlocks) + " BLOCKS";

  return data;
}

String getPoolAPIUrl(void) {
    poolAPIUrl = String(getPublicPool);
    if (Settings.PoolAddress == "public-pool.io") {
        poolAPIUrl = "https://public-pool.io:40557/api/client/";
    } 
    else {
        if (Settings.PoolAddress == "pool.nerdminers.org") {
            poolAPIUrl = "https://pool.nerdminers.org/users/";
        }
        else {
            switch (Settings.PoolPort) {
                case 3333:
                    if (Settings.PoolAddress == "pool.sethforprivacy.com")
                        poolAPIUrl = "https://pool.sethforprivacy.com/api/client/";
                    if (Settings.PoolAddress == "pool.solomining.de")
                        poolAPIUrl = "https://pool.solomining.de/api/client/";
                    // Add more cases for other addresses with port 3333 if needed
                    break;
                case 2018:
                    // Local instance of public-pool.io on Umbrel or Start9
                    poolAPIUrl = "http://" + Settings.PoolAddress + ":2019/api/client/";
                    break;
                default:
                    poolAPIUrl = String(getPublicPool);
                    break;
            }
        }
    }
    return poolAPIUrl;
}

// Called only from runAPICaller (background). Publishes into pData under lock.
void fetchPoolData(void){
    if(!((mPoolUpdate == 0) || (millis() - mPoolUpdate > UPDATE_POOL_min * 60 * 1000)))
        return;
    if (WiFi.status() != WL_CONNECTED) return;

    pool_data tmp;
    HTTPClient http;
    http.setTimeout(8000);
    try {
      String btcWallet = Settings.BtcWallet;
      if (btcWallet.indexOf(".")>0) btcWallet = btcWallet.substring(0,btcWallet.indexOf("."));
#ifdef SCREEN_WORKERS_ENABLE
      http.begin(poolAPIUrl+btcWallet);
#else
      http.begin(String(getPublicPool)+btcWallet);
#endif
      int httpCode = http.GET();
      if (httpCode == HTTP_CODE_OK) {
          String payload = http.getString();
          StaticJsonDocument<300> filter;
          filter["bestDifficulty"] = true;
          filter["workersCount"] = true;
          filter["workers"][0]["sessionId"] = true;
          filter["workers"][0]["hashRate"] = true;
          StaticJsonDocument<2048> doc;
          deserializeJson(doc, payload, DeserializationOption::Filter(filter));
          if (doc.containsKey("workersCount")) tmp.workersCount = doc["workersCount"].as<int>();
          const JsonArray& workers = doc["workers"].as<JsonArray>();
          float totalhashs = 0;
          for (const JsonObject& worker : workers)
            totalhashs += worker["hashRate"].as<double>();
          char totalhashs_s[16] = {0};
          suffix_string(totalhashs, totalhashs_s, 16, 0);
          tmp.workersHash = String(totalhashs_s);
          if (doc.containsKey("bestDifficulty")) {
            char best_diff_string[16] = {0};
            suffix_string(doc["bestDifficulty"].as<double>(), best_diff_string, 16, 0);
            tmp.bestDifficulty = String(best_diff_string);
          }
          doc.clear();
          mPoolUpdate = millis();
      } else {
          tmp.bestDifficulty = "P"; tmp.workersHash = "E"; tmp.workersCount = 0;
      }
      http.end();
    } catch(...) {
      Serial.println("####### Pool Error!");
      tmp.bestDifficulty = "P"; tmp.workersHash = "Error"; tmp.workersCount = 0;
      http.end();
    }
    std::lock_guard<std::mutex> lk(s_apiMtx);
    pData = tmp;
}

// Display-side: never touches the network.
pool_data getPoolData(void){
    std::lock_guard<std::mutex> lk(s_apiMtx);
    return pData;
}

// ---------------------------------------------------------------------
//  Background task: all outbound HTTP for the status screens lives here so the
//  display task never blocks on the network. Spawn once, after WiFi is up.
// ---------------------------------------------------------------------
void runAPICaller(void *name){
    Serial.printf("\n[API] caller task started on core %d\n", xPortGetCoreID());
    for (;;) {
        if (WiFi.status() == WL_CONNECTED) {
            fetchTime();
            fetchBlockHeight();
            fetchBTCprice();
            updateGlobalData();
            fetchPoolData();
        }
        // poll fast until the clock and block height have synced at least once
        bool warmed = (mTriggerUpdate != 0) && (mHeightUpdate != 0);
        vTaskDelay((warmed ? 15000 : 3000) / portTICK_PERIOD_MS);
    }
}
