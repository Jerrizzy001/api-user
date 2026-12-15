const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

let mongoDBConnectionString = process.env.MONGO_URL;

let Schema = mongoose.Schema;

let userSchema = new Schema({
  userName: {
    type: String,
    unique: true
  },
  password: String,
  favourites: [String],
  history: [String]
});

let User;
let connectPromise = null;

// Connect once and reuse the connection (important on serverless hosts like Vercel).
// If the connection fails, forget the attempt so the next request can retry.
module.exports.connect = function () {
  if (User) return Promise.resolve();
  if (connectPromise) return connectPromise;

  connectPromise = new Promise(function (resolve, reject) {
    if (!mongoDBConnectionString) {
      return reject(new Error("MONGO_URL is not set"));
    }

    // Fail fast instead of hanging until the host's function timeout
    let db = mongoose.createConnection(mongoDBConnectionString, { serverSelectionTimeoutMS: 8000 });

    db.on('error', err => reject(err));

    db.once('open', () => {
      User = db.model("users", userSchema);
      resolve();
    });
  }).catch(err => {
    connectPromise = null;
    throw err;
  });

  return connectPromise;
};

module.exports.registerUser = function (userData) {
  return new Promise(function (resolve, reject) {
    if (userData.password != userData.password2) {
      reject("Passwords do not match");
    } else {
      bcrypt.hash(userData.password, 10).then(hash => {
        userData.password = hash;
        let newUser = new User(userData);

        newUser.save().then(() => {
          resolve("User " + userData.userName + " successfully registered");
        }).catch(err => {
          if (err.code == 11000) {
            reject("User Name already taken");
          } else {
            reject("There was an error creating the user: " + err);
          }
        });
      }).catch(err => reject(err));
    }
  });
};

module.exports.checkUser = function (userData) {
  return new Promise(function (resolve, reject) {
    User.findOne({ userName: userData.userName })
      .exec()
      .then(user => {
        if (!user) return reject("User not found");
        bcrypt.compare(String(userData.password || ""), user.password).then(res => {
          if (res === true) {
            resolve(user);
          } else {
            reject("Incorrect password for user " + userData.userName);
          }
        }).catch(() => reject("Unable to check password for user " + userData.userName));
      }).catch(err => {
        reject("Unable to find user " + userData.userName);
      });
  });
};

module.exports.getFavourites = function (id) {
  return new Promise(function (resolve, reject) {
    User.findById(id)
      .exec()
      .then(user => {
        if (!user) return reject(`User with id ${id} not found`);
        resolve(user.favourites);
      }).catch(err => {
        reject(`Unable to get favourites for user with id: ${id}`);
      });
  });
};

module.exports.addFavourite = function (id, favId) {
  return new Promise(function (resolve, reject) {
    User.findById(id).exec().then(user => {
      if (!user) return reject("User not found");

      if (user.favourites.length < 50) {
        User.findByIdAndUpdate(id,
          { $addToSet: { favourites: favId } },
          { new: true }
        ).exec()
          .then(user => {
            if (!user) return reject("User not found after update");
            resolve(user.favourites);
          })
          .catch(err => reject(`Unable to update favourites for user with id: ${id}`));
      } else {
        reject(`Unable to update favourites: limit reached`);
      }
    }).catch(err => {
      reject(`Unable to find user with id: ${id}`);
    });
  });
};

module.exports.removeFavourite = function (id, favId) {
  return new Promise(function (resolve, reject) {
    User.findByIdAndUpdate(id,
      { $pull: { favourites: favId } },
      { new: true }
    ).exec()
      .then(user => {
        if (!user) return reject("User not found");
        resolve(user.favourites);
      })
      .catch(err => {
        reject(`Unable to update favourites for user with id: ${id}`);
      });
  });
};

module.exports.getHistory = function (id) {
  return new Promise(function (resolve, reject) {
    User.findById(id)
      .exec()
      .then(user => {
        if (!user) return reject(`User with id ${id} not found`);
        resolve(user.history);
      }).catch(err => {
        reject(`Unable to get history for user with id: ${id}`);
      });
  });
};

module.exports.addHistory = function (id, historyId) {
  return new Promise(function (resolve, reject) {
    User.findById(id).exec().then(user => {
      if (!user) return reject("User not found");

      if (user.history.length < 50) {
        User.findByIdAndUpdate(id,
          { $addToSet: { history: historyId } },
          { new: true }
        ).exec()
          .then(user => {
            if (!user) return reject("User not found after update");
            resolve(user.history);
          })
          .catch(err => reject(`Unable to update history for user with id: ${id}`));
      } else {
        reject(`Unable to update history: limit reached`);
      }
    }).catch(err => {
      reject(`Unable to find user with id: ${id}`);
    });
  });
};

module.exports.removeHistory = function (id, historyId) {
  return new Promise(function (resolve, reject) {
    User.findByIdAndUpdate(id,
      { $pull: { history: historyId } },
      { new: true }
    ).exec()
      .then(user => {
        if (!user) return reject("User not found");
        resolve(user.history);
      })
      .catch(err => {
        reject(`Unable to update history for user with id: ${id}`);
      });
  });
};

module.exports.getUserById = function (id) {
  return new Promise((resolve, reject) => {
    User.findById(id)
      .exec()
      .then(user => {
        if (!user) return reject("User not found");
        resolve(user);
      })
      .catch(err => reject("Unable to find user"));
  });
};
